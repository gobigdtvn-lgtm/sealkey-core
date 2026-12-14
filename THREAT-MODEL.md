# SealKey threat model

## Assets
- Secrets sealed by the user (API keys, tokens, credential files).
- The vault file itself (`vault.dat` by default, or a chosen path).

## Adversaries considered
- **Accidental exposure** — secrets committed to git, synced to cloud folders, pasted into chat,
  left in `.env` files. This is the main threat SealKey addresses.
- **Another non-admin local user** — someone else on the same machine reading the vault file.
  Local Administrators and SYSTEM are explicitly out of scope: they can extract DPAPI master keys.
- **File tampering** — a modified/corrupted entry that should not be trusted.
- **Machine move (failure mode, not adversary)** — copying the vault to another machine or
  reinstalling Windows makes prior seals unreadable; this is expected DPAPI behavior.

## Out of scope
- **Malware or code running as your Windows user.** DPAPI unwraps for that user; SealKey cannot
  distinguish your script from an attacker's script. It reduces leaks, not local compromise.
- **Memory scraping, keyloggers, screen capture.**
- **Physical access to an unlocked session.**
- **Shared/team secrets.** DPAPI is per-user, per-machine. Use a server-side secrets manager for
  anything shared.
- **Denial of service.** An attacker who can delete the vault file can destroy availability; keep
  backups of the sealed originals if that matters.

## Properties
- Sealing uses Windows DPAPI with a per-entry context value derived from the entry name (DPAPI
  calls this "entropy"; it is domain separation/context binding, not secret key material). Blobs
  are stored base64-encoded with a version tag.
- Writes are atomic (temp file + replace); a failed write does not corrupt the existing vault.
- Unseal validates entry names and refuses protected paths; malformed entries are quarantined
  rather than decrypted.
- Oversized payloads (>1 MiB) are rejected.
- The GUI clears its text widget and clipboard after sealing. Windows Clipboard History
  (`Win+V`), if enabled, is not purged by `clipboard_clear()` and may retain the pasted text.

## Non-properties
- Not a password manager with an independent master password. If an attacker has your Windows
  session, they have your seals.
- Not an HSM or hardware-backed store.
- Not a guarantee against a compromised Windows installation.

## Reporting
If you find a flaw in this threat model or the implementation, open an issue with a minimal
reproduction. Do not include real secrets.
