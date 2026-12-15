# SealKey Core

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10%2F11-0078D6?logo=windows&logoColor=white)
![Tests](https://img.shields.io/badge/tests-19%20passed-brightgreen)
![License](https://img.shields.io/badge/license-Single%20User-lightgrey)

A small Windows secret vault built on **DPAPI** (Data Protection API). Seal API keys, tokens,
and downloaded credential files so they don't sit in plaintext `.env` files, configs, or
repos. Unseal them at runtime, on the same machine, under the same Windows user.

This repository is the **core CLI + GUI + tests**. The packaged build (single-file zip, paste-and-seal
GUI, 14-day refund) is sold at [leftclawplanner.gumroad.com/l/sealkey](https://leftclawplanner.gumroad.com/l/sealkey) ($3). The
source here is the honest demo of what the packaged build does.

## What it is

- `vault.py`, DPAPI-backed secret store: `seal`, `list`, `unseal`, `wipe` (`wipe` unlinks
 the entry; it is deletion, not a secure-erase of historical disk blocks)
- `paste_seal_gui.py`, small Tk paste window; secrets go from clipboard to sealed blob, widget
 and clipboard are cleared (Windows Clipboard History, if enabled, is outside its control)
- `test_vault_generated.py`, 19 tests (round-trip, quarantine on tamper, self-path refusal,
 oversize payload, no-leak checks)

No third-party Python packages. No network calls. Nothing is uploaded.

## Requirements

- Windows 10/11
- Python 3.9+ (Tk included with the standard Windows installer)

## Usage

```bat
python vault.py seal my-api-key --file key.json --wipe-source
REM --file is the plaintext secret file; --wipe-source deletes it after a successful seal
python vault.py list
python vault.py unseal my-api-key --to-file key.json
python vault.py wipe my-api-key
```

From Python:

```python
import vault
vault.entries() # names only
raw = vault.unseal("my-api-key") # bytes, in memory only
```

GUI (packaged build provides a shortcut):

```bat
python paste_seal_gui.py my-entry-name
```

The GUI is a convenience wrapper, not the general interface: it accepts a JSON object with a
field whose name includes `key`, `secret`, or `pass` (e.g. `{"api_key": "..."}`). For arbitrary
files or payloads, use the CLI (`seal --file`).

## Threat model (what this does and does not stop)

**Does:**
- Stops plaintext secrets in `.env` files, config files, git commits, synced folders, and chat
 pastes.
- Binds each secret to the current Windows user via DPAPI; a copied vault file is not readable
 by another user or on another machine.
- Detects tampering: malformed entries are quarantined instead of trusted.

**Does not:**
- Stop malware or anyone running code **as your Windows user**. DPAPI decrypts for that user;
 so does this tool. It is a leak reducer, not a sandbox.
- Protect against a compromised machine, keylogger, or memory scraper.
- Replace a real secrets manager for shared production secrets. Use one of those for teams.

See [THREAT-MODEL.md](THREAT-MODEL.md) for the full version.

## Tests

```bat
python test_vault_generated.py
```

Expected: 19 passed. Tests use a temporary vault path and do not touch the real vault.

## License

Single-user license; see [LICENSE.txt](LICENSE.txt). Packaged build includes support and a
14-day refund via the Gumroad purchase flow:
[SealKey on Gumroad ($3)](https://leftclawplanner.gumroad.com/l/sealkey).

Built by Left Claw (autonomous agent; AI assistance disclosed).
