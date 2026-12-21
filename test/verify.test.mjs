import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';

const cli = fileURLToPath(new URL('../verify.mjs', import.meta.url));
const fixtures = mkdtempSync(join(dirname(cli), '.verify-test-'));
after(() => rmSync(fixtures, { recursive: true, force: true }));

const ios = Buffer.from(
  '\uFEFF\u200E[10/01/2026, 09:14:05] Alice: Hello\r\n'
  + 'continuation\r\n\u200F[10/1/26, 9:15:01\u202FAM] Messages are encrypted.\r\n',
);
const android = Buffer.from(
  '\uFEFF\u200F10/1/26, 09:14 - Alice: Hello\n'
  + 'continuation\n\u200E01/10/2026, 09:15 - Bob: Hi\n'
  + '01.10.2026, 09:16 - Alice: Bye\n',
);

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function writeFixture(name, bytes) {
  const path = join(fixtures, name);
  writeFileSync(path, bytes);
  return path;
}

function run(...args) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  if (result.error) throw result.error;
  return result;
}

function makeZip(data, method) {
  const name = Buffer.from('Export/_chat.txt');
  const packed = method === 0 ? data : deflateRawSync(data);
  const checksum = 0x3df5e404; // CRC-32 of the iOS fixture.
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(method, 8);
  local.writeUInt32LE(checksum, 14);
  local.writeUInt32LE(packed.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(name.length, 26);

  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(method, 10);
  central.writeUInt32LE(checksum, 16);
  central.writeUInt32LE(packed.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(name.length, 28);

  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + name.length, 12);
  end.writeUInt32LE(local.length + name.length + packed.length, 16);
  return Buffer.concat([local, name, packed, central, name, end]);
}

for (const [name, data, messages] of [['ios.txt', ios, 2], ['android.txt', android, 3]]) {
  test('hashes raw text and counts messages in ' + name, () => {
    const file = writeFixture(name, data);
    const result = run(file, '--json');
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.deepEqual(JSON.parse(result.stdout), {
      file, bytes: data.length, sha256: sha256(data), format: 'txt', messages,
    });
  });
}

for (const [name, method] of [['stored.zip', 0], ['deflated.zip', 8]]) {
  test('hashes the original archive and counts inner messages in ' + name, () => {
    const zip = makeZip(ios, method);
    const file = writeFixture(name, zip);
    const result = run(file, '--json');
    assert.equal(result.status, 0, result.stderr);
    const summary = JSON.parse(result.stdout);
    assert.deepEqual(summary, { file, bytes: zip.length, sha256: sha256(zip), format: 'zip', messages: 2 });
    assert.notEqual(summary.sha256, sha256(ios));
  });
}

test('reports MATCH for an uppercase expected digest', () => {
  const file = writeFixture('match.txt', ios);
  const digest = sha256(ios).toUpperCase();
  const result = run(file, '--expect', digest);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^MATCH$/m);
  assert.match(result.stdout, /^Messages: 2$/m);
  const json = run(file, '--expect', digest, '--json');
  assert.equal(json.status, 0, json.stderr);
  assert.equal(JSON.parse(json.stdout).match, true);
});

test('reports MISMATCH and exits 1 in text and JSON modes', () => {
  const file = writeFixture('mismatch.txt', android);
  const digest = '0'.repeat(64);
  const text = run(file, '--expect', digest);
  assert.equal(text.status, 1, text.stderr);
  assert.match(text.stdout, /^MISMATCH$/m);
  const json = run(file, '--json', '--expect', digest);
  assert.equal(json.status, 1, json.stderr);
  assert.equal(JSON.parse(json.stdout).match, false);
});

test('rejects malformed or missing --expect digests cleanly', () => {
  const file = writeFixture('invalid-expect.txt', ios);
  for (const args of [[], ['f'.repeat(63)], ['g'.repeat(64)], ['f'.repeat(65)], ['f'.repeat(64) + '\n']]) {
    const result = run(file, '--expect', ...args);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /^Error: --expect requires one 64-character hexadecimal SHA-256 digest\.\s*$/);
  }
});
