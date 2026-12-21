#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename, extname } from 'node:path';
import { inflateRawSync } from 'node:zlib';

const usage = 'Usage: node verify.mjs <file.txt|file.zip> [--expect <64-hex-sha256>] [--json]\n'
  + '       node verify.mjs --help';

function parseArgs(args) {
  let file;
  let expect;
  let json = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--json') {
      json = true;
    } else if (arg === '--expect') {
      const digest = args[++i];
      if (expect || digest?.length !== 64 || !/^[a-f\d]{64}$/i.test(digest)) {
        throw new Error('--expect requires one 64-character hexadecimal SHA-256 digest.');
      }
      expect = digest.toLowerCase();
    } else if (arg.startsWith('-') || file) {
      throw new Error('Unexpected argument: ' + arg);
    } else {
      file = arg;
    }
  }
  const format = file && extname(file).toLowerCase().slice(1);
  if (format !== 'txt' && format !== 'zip') {
    throw new Error('Provide one .txt or .zip file. See --help.');
  }
  return { file, expect, json, format };
}

function extractTranscript(zip) {
  // The end record can be followed by up to 65,535 bytes of ZIP comment.
  let end = zip.length - 22;
  const earliest = Math.max(0, end - 0xffff);
  for (; end >= earliest; end--) {
    if (zip.readUInt32LE(end) === 0x06054b50
        && end + 22 + zip.readUInt16LE(end + 20) === zip.length) break;
  }
  if (end < earliest) throw new Error('Invalid ZIP end record.');

  const entries = zip.readUInt16LE(end + 10);
  const directory = zip.readUInt32LE(end + 16);
  const directoryEnd = directory + zip.readUInt32LE(end + 12);
  if (zip.readUInt16LE(end + 4) || zip.readUInt16LE(end + 6)
      || zip.readUInt16LE(end + 8) !== entries || entries === 0xffff
      || directoryEnd > end) {
    throw new Error('Unsupported or invalid ZIP directory.');
  }

  let transcript;
  let offset = directory;
  for (let i = 0; i < entries; i++) {
    if (offset + 46 > directoryEnd || zip.readUInt32LE(offset) !== 0x02014b50) {
      throw new Error('Invalid ZIP directory entry.');
    }
    const nameEnd = offset + 46 + zip.readUInt16LE(offset + 28);
    const next = nameEnd + zip.readUInt16LE(offset + 30) + zip.readUInt16LE(offset + 32);
    if (next > directoryEnd) throw new Error('Truncated ZIP directory entry.');
    const name = zip.toString('utf8', offset + 46, nameEnd).replaceAll('\\', '/');
    const leaf = basename(name).toLowerCase();
    if (leaf.endsWith('.txt') && !name.endsWith('/')
        && !name.startsWith('__MACOSX/') && !leaf.startsWith('._')) {
      const preferred = leaf === '_chat.txt';
      if (!transcript || (preferred && !transcript.preferred)) {
        transcript = {
          preferred,
          flags: zip.readUInt16LE(offset + 8),
          method: zip.readUInt16LE(offset + 10),
          packedSize: zip.readUInt32LE(offset + 20),
          size: zip.readUInt32LE(offset + 24),
          header: zip.readUInt32LE(offset + 42),
        };
      }
    }
    offset = next;
  }

  if (!transcript) throw new Error('ZIP contains no .txt transcript.');
  const { flags, method, packedSize, size, header } = transcript;
  if (flags & 1) throw new Error('Encrypted ZIP transcripts are unsupported.');
  if (header + 30 > directory || zip.readUInt32LE(header) !== 0x04034b50) {
    throw new Error('Invalid ZIP local header.');
  }
  const start = header + 30 + zip.readUInt16LE(header + 26) + zip.readUInt16LE(header + 28);
  if (start + packedSize > directory) throw new Error('Truncated ZIP transcript.');
  const packed = zip.subarray(start, start + packedSize);
  if (method !== 0 && method !== 8) throw new Error('Unsupported ZIP compression method.');
  const data = method === 0 ? packed : inflateRawSync(packed, { maxOutputLength: Math.max(1, size) });
  if (data.length !== size) throw new Error('ZIP transcript size does not match its directory entry.');
  return data;
}

function countMessages(data) {
  const ios = /^\[\d{1,2}([/.])\d{1,2}\1(?:\d{4}|\d{2}),\s*\d{1,2}:\d{2}:\d{2}(?:\s*[AP]M)?\]/i;
  const android = /^\d{1,2}([/.])\d{1,2}\1(?:\d{4}|\d{2}),\s*\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AP]M)?\s+-\s/i;
  let messages = 0;
  for (const line of data.toString('utf8').split(/\r\n|\n|\r/)) {
    const clean = line.replace(/[\uFEFF\u200E\u200F\u202F]/g, '');
    if (ios.test(clean) || android.test(clean)) messages++;
  }
  return messages;
}

function main(args) {
  if (args.length === 1 && args[0] === '--help') {
    console.log(usage);
    return;
  }
  const { file, expect, json, format } = parseArgs(args);
  const raw = readFileSync(file);
  const sha256 = createHash('sha256').update(raw).digest('hex');
  const messages = countMessages(format === 'zip' ? extractTranscript(raw) : raw);
  const summary = { file, bytes: raw.length, sha256, format, messages };
  if (expect) summary.match = sha256 === expect;

  if (json) {
    console.log(JSON.stringify(summary));
  } else {
    console.log('File: ' + file);
    console.log('Bytes: ' + summary.bytes);
    console.log('SHA-256: ' + sha256);
    console.log('Format: ' + format);
    console.log('Messages: ' + messages);
    if (expect) console.log(summary.match ? 'MATCH' : 'MISMATCH');
  }
  if (summary.match === false) process.exitCode = 1;
}

try {
  main(process.argv.slice(2));
} catch (error) {
  console.error('Error: ' + error.message);
  process.exitCode = 2;
}
