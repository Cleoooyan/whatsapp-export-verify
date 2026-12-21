# whatsapp-export-verify

Zero-dependency Node.js CLI to independently verify the SHA-256 integrity hash and inspect message structure of exported WhatsApp `.txt` and `.zip` chat archives — 100% offline.

## Why this exists

When a WhatsApp chat export is formatted into a paginated PDF for court filings, USCIS relationship packets, landlord-tenant disputes, or HR documentation, keeping the original `.txt` or `.zip` export alongside the PDF lets another party verify that the source file was not altered before formatting.

Tools such as [ChatProofPDF](https://chatproofpdf.com/) compute the SHA-256 digest of the raw export bytes in browser memory and print it on the PDF cover sheet. This standalone CLI lets anyone — opposing counsel, a mediator, or your own archive script — recompute and verify that exact digest offline without trusting any web app.

## Requirements

- Node.js 22 or later (no `npm install`, zero third-party dependencies).

## Usage

Inspect a WhatsApp `.txt` or `.zip` export and print its SHA-256 hash:

```sh
node verify.mjs path/to/WhatsApp-Chat.zip
```

Verify a source archive against the SHA-256 digest printed on a PDF cover sheet:

```sh
node verify.mjs path/to/WhatsApp-Chat.zip --expect <64-char-sha256-hex>
```

Output machine-readable JSON:

```sh
node verify.mjs path/to/WhatsApp-Chat.zip --json
```

### Independent OS one-liners (no Node.js required)

You can verify the exact same raw-file SHA-256 with built-in operating system tools:

- **macOS**: `shasum -a 256 path/to/WhatsApp-Chat.zip`
- **Linux**: `sha256sum path/to/WhatsApp-Chat.zip`
- **Windows (PowerShell)**: `Get-FileHash -Algorithm SHA256 path\to\WhatsApp-Chat.zip`

## Supported WhatsApp export quirks

- **iOS bracketed timestamps**: `[10/1/26, 9:14:05 AM] Sender: Message` and 24-hour variants
- **Android dash-delimited timestamps**: `10/1/26, 09:14 - Sender: Message` and dotted date variants
- **Invisible directional markers**: Strips UTF-8 BOM (`U+FEFF`), LRM (`U+200E`), RLM (`U+200F`), and narrow no-break space (`U+202F`) before parsing lines
- **ZIP archives**: Hashes the exact raw `.zip` bytes and inspects the embedded `.txt` transcript (stored or deflated) without writing temporary files to disk

## Formatting exports into PDF or CSV

If you need a paginated, Bates-numbered PDF with inline JPEG photos from a `.zip` export and a UTF-8 CSV timeline without uploading files to a server, see [ChatProofPDF](https://chatproofpdf.com/) (runs 100% locally in browser memory).

## License

MIT
