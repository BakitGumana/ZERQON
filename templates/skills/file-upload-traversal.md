---
name: file-upload-traversal
tags: [upload, file-upload, path-traversal, lfi, rfi, directory-traversal, webshell, content-type, magic-bytes]
---

# File upload & path traversal

Two related sins: putting a file where it executes, and making a path escape
its directory. Baseline a normal upload/read first ([[methodology]]).

## Upload filter bypass

Map what the server checks, then defeat the weakest check:
- **Extension**: double extensions (`shell.php.jpg`), case (`.pHp`),
  alternates (`.php5`, `.phtml`, `.asp;.jpg`), trailing dot/space/null
  (`shell.php%00.jpg`, `shell.php.`).
- **Content-Type**: set `image/png` on a script payload - many servers trust
  the header over the bytes.
- **Magic bytes**: prepend a valid image signature (`GIF89a;`) then the
  payload; polyglots pass a magic-byte check and still execute.
- **Where it lands**: the finding needs the file to be (a) reachable by URL and
  (b) executed by the server. An upload to a non-executable CDN path is not
  RCE - note it, keep looking for the exec path.

## Prove execution safely

A webshell is a destructive, persistent artifact - do NOT drop a full shell.
Prove execution with the minimum: a file that prints a unique marker or makes
an out-of-band callback with a token, then stop. Delete it if the app allows.
Safe mode blocks destructive actions - keep it on and keep proof minimal
([[bug-bounty-platforms]] safe-harbor).

## Path traversal (LFI/RFI)

- **Traversal**: `../` sequences (and encodings `%2e%2e%2f`, `....//`,
  double-encoding) in any path/filename parameter, download endpoints, and
  the upload `filename` itself (overwrite a config outside the upload dir).
- **LFI**: an `include`/`require`/template param that reads an attacker path -
  read ONE non-sensitive marker file to prove it (`/etc/hostname`, a known app
  file), not user data or secrets. LFI can chain to RCE (log poisoning, PHP
  wrappers, session files) - note the chain, demonstrate the read.
- **RFI**: remote includes (where `allow_url_include` is on) - point at an
  attacker URL serving a benign marker; the fetch proves it.

## Reporting

Bind the upload/read request and quote the proof (the marker output, the
leaked `/etc/hostname` line) ([[finding-evidence]]). State the exact bypass,
where the file landed or what path escaped, and the demonstrated impact
(RCE / arbitrary file read / overwrite) against what you actually showed.
Secrets found via traversal → [[secrets-exposure]].
