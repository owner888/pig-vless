# Changelog

What changed, newest first, in pig's format: `## Unreleased` while working, `## [x.y.z] - YYYY-MM-DD`
at release. The version lives in the git tag only.

## [0.2.3] - 2026-12-14

### New Features

- **`pig vless start [-d] [--host H] [--port N] | stop | restart | status | keygen`** — the inbound from the shell, with no session, for a server that keeps the port open with nobody logged in. `-d` runs it in the background with `~/.pig/agent/vless.pid` and `vless.log`, through pig's package commands (`extra.pig.cli`, pig after 2.0.45). It reads the same settings as `/vless` (`src/Config.php`, shared by both), so the phone's link does not change; `/vless start` says when `pig vless` already holds the port. `--host` / `--port` are that run's, as `pig web start`'s: `vless.listen` is not rewritten, the daemon keeps its address in the pid file for `status`, and `restart` keeps it unless given new ones.

### Fixed

- Restore `/vless` on pig 2.0.68+. Both commands save generated UUIDs and REALITY keys in private `vless.json` without modifying pig's settings. Existing `vless` settings still work as defaults.

## [0.2.2] - 2026-11-29

### Fixed

- **REALITY failed on PHP 8.3 with `Undefined constant "PigVless\OPENSSL_KEYTYPE_X25519"`** — `OPENSSL_KEYTYPE_X25519`, `OPENSSL_KEYTYPE_ED25519` and Ed25519 `openssl_sign()` exist only from PHP 8.4. X25519 key generation and ECDH, and the temporary Ed25519 key and its CertificateVerify signature, now use `ext-sodium`, which has them on every PHP pig supports; a PHP without ext-sodium is told so by name.

## [0.2.1] - 2026-11-29

### Fixed

- **Phone hanging up mid-connect crashed pig** — the outbound connect probe (`onWritable`) was not cancelled when the relay closed before the connect finished, so the next loop tick threw `Writer … watches a closed stream`. Closing the outbound connection now takes the probe off the loop.

## [0.2.0] - 2026-11-25

### New Features

- **VLESS + TCP + REALITY (`src/Reality.php`)** — Pure-PHP TLS 1.3 + REALITY record-layer protocol over `ext-openssl`: X25519 ECDH (`0x001d` and hybrid `X25519MLKEM768` `0x11ec`), HKDF-SHA256 (`"REALITY"`) + AES-256-GCM authentication of `ClientHello.sessionId`, temporary Ed25519 X.509 certificate signed with `HMAC-SHA512(AuthKey, ed25519Pub)`, transparent fallback to `dest` on unauthorized probes, `/vless keygen` command, and `security=reality&flow=xtls-rprx-vision&pbk=…&sid=…` share links.
- **XTLS Vision (`src/Vision.php`, `flow=xtls-rprx-vision`)** — VLESS protobuf `Addons.Flow` decoding, randomized inner TLS handshake padding/unpadding, inner TLS 1.3 detection, and zero-copy direct splice (`CommandPaddingDirect = 2`, bypassing outer TLS 1.3 AEAD once inner `ApplicationData` starts).

## [0.1.0] - 2026-11-11

### New Features

- **A package of its own** — `pig-vless` is no longer bundled with pig: `pig install git:github.com/owner888/pig-vless`. Same `/vless start | stop | restart | status` command and `vless.*` settings; `disabledExtensions: ["pig-vless"]` carries over. `pig update` removes the old bundled copy.
- **VLESS over WebSocket (`vless.wsPath`)** — RFC 6455 binary frames (`OPCODE_BINARY`), `Sec-WebSocket-Protocol` 0-RTT early data, and `type=ws&path=…` share links alongside raw TCP and TLS.
- **Non-blocking DNS resolution** — domain targets are resolved off the event loop through `Pig\Async\Dns` while buffering early payload bytes.
