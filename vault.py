"""vault.py — seal API keys with Windows DPAPI.

Secrets are encrypted so that only your Windows user on this machine can
decrypt them (same mechanism Chrome uses for stored passwords). Plaintext
never appears in chat, logs, or project files.

Usage:
  python vault.py seal <name>                          paste a secret, finish with a line "EOF"
  python vault.py seal <name> --stdin                   read secret from stdin (pipe or paste+EOF)
  python vault.py seal <name> --file <path>             seal a key file (e.g. downloaded CDP key JSON)
  python vault.py seal <name> --file <p> --wipe-source  ...and delete the plaintext source after sealing
  python vault.py list                                  show sealed entry names (never values)
  python vault.py unseal <name>                         print plaintext to stdout (careful)
  python vault.py unseal <name> --to-file <path>        write plaintext to a file (delete it after use)
  python vault.py wipe <name>                           remove an entry
"""
import argparse
import base64
import ctypes
import json
import os
import re
import sys
import tempfile
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path

VAULT = Path(__file__).parent / "vault.enc"
AUDIT_LOG = Path(__file__).parent / "vault_audit.log"
CRYPTPROTECT_UI_FORBIDDEN = 0x1
MAX_SECRET_BYTES = 1024 * 1024  # 1 MiB — refuses accidental huge-file seals
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


def _audit(op: str, entry: str, result: str):
    """Append-only metadata log. NEVER values, keys, or secret material.

    Never raises: the audit log is best-effort metadata. Letting an
    OSError here escape would turn an already-succeeded seal/wipe (or
    an already-failed decryption) into a traceback and mask the real
    outcome, so failures degrade to a stderr warning instead."""
    line = (f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} "
            f"{op} {entry} {result}\n")
    try:
        with AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(line)
    except OSError as e:
        try:
            sys.stderr.write(f"WARNING: could not write audit log ({e}).\n")
        except Exception:
            pass


def valid_name(name: str) -> bool:
    return bool(NAME_RE.fullmatch(name or ""))


def check_name(name: str):
    if not valid_name(name):
        sys.exit(f"Error: bad entry name '{name}' — use letters, digits, - or _ (max 64).")


def _is_protected(path: Path) -> bool:
    """True if path resolves to the vault file or audit log itself.

    Sealing the vault file as a secret (then wiping it) or unsealing
    over it would destroy the vault — refuse outright."""
    try:
        return path.resolve() in (VAULT.resolve(), AUDIT_LOG.resolve())
    except OSError:
        return False


class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]


_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.LocalFree.argtypes = [wintypes.HLOCAL]

_crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
_crypt32.CryptProtectData.restype = wintypes.BOOL
_crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL


def _entropy_for(name: str) -> bytes:
    """DPAPI optional entropy binding a blob to its entry name (v2 entries).

    Swapping two entries' blobs in vault.enc then fails to decrypt.
    This does not stop same-user malware (it can read this code/name).
    """
    return b"vault.py/v1\x00" + name.encode("utf-8")


def _entropy_blob(entropy):
    """(buffer, blob) for entropy bytes, or (None, None). Buffer must
    outlive the CryptProtect/UnprotectData call."""
    if not entropy:
        return None, None
    buf = ctypes.create_string_buffer(entropy, len(entropy))
    return buf, _BLOB(len(entropy), ctypes.cast(buf, ctypes.c_void_p))


def protect(data: bytes, description: str, entropy: bytes = None) -> bytes:
    buf = ctypes.create_string_buffer(data, len(data))
    in_blob = _BLOB(len(data), ctypes.cast(buf, ctypes.c_void_p))
    out_blob = _BLOB()
    ebuf, eblob = _entropy_blob(entropy)
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob), description,
        ctypes.byref(eblob) if eblob is not None else None, None, None,
        CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob))
    if not ok:
        if len(data):
            ctypes.memset(buf, 0, len(data))
        raise OSError(f"CryptProtectData failed (winerror {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        # Best-effort zeroing of ctypes buffers (Python bytes copies of the
        # plaintext cannot be wiped; see AUDIT.md limitations).
        if out_blob.pbData and out_blob.cbData:
            ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)
        if len(data):
            ctypes.memset(buf, 0, len(data))


def unprotect(blob: bytes, entropy: bytes = None) -> bytes:
    buf = ctypes.create_string_buffer(blob, len(blob))
    in_blob = _BLOB(len(blob), ctypes.cast(buf, ctypes.c_void_p))
    out_blob = _BLOB()
    ebuf, eblob = _entropy_blob(entropy)
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None,
        ctypes.byref(eblob) if eblob is not None else None, None, None,
        CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob))
    if not ok:
        raise OSError(
            f"CryptUnprotectData failed (winerror {ctypes.get_last_error()}) "
            "— sealed data can only be decrypted by the same Windows user on this machine")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData and out_blob.cbData:
            ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


# --- vault file ---------------------------------------------------------------
def _load(for_write=False):
    """Load and validate. Fails CLOSED on corruption — never returns partial data.

    Read paths skip malformed entries with a warning; write paths
    (for_write=True) refuse outright so a later save cannot silently
    delete entries this build does not understand."""
    if not VAULT.exists():
        return {"version": 1, "entries": {}}
    try:
        data = json.loads(VAULT.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        sys.exit(f"Error: vault file is corrupt ({e}). Restore from backup — "
                 f"refusing to proceed rather than risk losing entries.")
    if (not isinstance(data, dict) or data.get("version") != 1
            or not isinstance(data.get("entries"), dict)):
        sys.exit("Error: vault file has an unrecognized format. Refusing to proceed.")
    clean, bad = {}, []
    for name, meta in data["entries"].items():
        # A blob that is not decodable base64 counts as malformed
        # (quarantined like other bad entries) instead of passing load
        # and only failing later at unseal (round-2 audit, call 4c).
        # Load still cannot prove a decodable blob is genuine DPAPI
        # data — wrong-bytes blobs fail at unprotect time.
        blob_ok = False
        blob = meta.get("blob") if isinstance(meta, dict) else None
        if isinstance(blob, str) and blob:
            try:
                blob_ok = bool(base64.b64decode(blob, validate=True))
            except (base64.binascii.Error, ValueError):
                blob_ok = False
        if (isinstance(name, str) and valid_name(name)
                and isinstance(meta, dict) and blob_ok
                and isinstance(meta.get("sealed"), str)):
            clean[name] = meta
        else:
            bad.append(str(name)[:40])
    if bad and for_write:
        sys.exit("Error: vault contains malformed entr(ies): "
                 f"{', '.join(bad)}. Refusing to modify the vault, which would "
                 "delete them. Back up vault.enc and remove/fix those entries "
                 "by hand first.")
    if bad:
        sys.stderr.write(
            f"WARNING: ignoring {len(bad)} malformed vault entr(ies): "
            f"{', '.join(bad)}. Back up vault.enc before editing it by hand.\n")
    data["entries"] = clean
    return data


def _save(data):
    """Atomic write: temp file + fsync + replace. No torn vaults on crash."""
    tmp = tempfile.NamedTemporaryFile("w", dir=str(VAULT.parent),
                                      delete=False, encoding="utf-8")
    try:
        tmp.write(json.dumps(data, indent=2))
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp.close()
        os.replace(tmp.name, VAULT)
    except BaseException:
        # Close BEFORE unlink: on Windows an open NamedTemporaryFile
        # cannot be deleted (no FILE_SHARE_DELETE), which would orphan
        # the temp file. (For unseal --to-file that temp holds plaintext.)
        try:
            tmp.close()
        except Exception:
            pass
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
        raise


def _read_secret(args) -> bytes:
    if args.file:
        try:
            secret = Path(args.file).read_bytes()
        except OSError as e:
            sys.exit(f"Error: cannot read {args.file} ({e}).")
    elif args.stdin:
        # Read raw bytes when available: text-mode stdin on Windows uses
        # the console codepage, which is lossy for non-ASCII input.
        raw = getattr(sys.stdin, "buffer", sys.stdin).read()
        secret = raw if isinstance(raw, bytes) else raw.encode()
    else:
        print("Paste the secret. Finish with a line containing only: EOF")
        lines = []
        saw_eof = False
        for line in sys.stdin:
            if line.strip() == "EOF":
                saw_eof = True
                break
            lines.append(line)
        if not saw_eof:
            sys.stderr.write("WARNING: input ended without an EOF line "
                             "— sealing whatever was received.\n")
        text = "".join(lines)
        # Drop the single trailing line terminator of the last pasted line
        # (e.g. the newline after a pasted token); interior newlines stay.
        if text.endswith("\r\n"):
            text = text[:-2]
        elif text.endswith("\n"):
            text = text[:-1]
        secret = text.encode()
    if not secret.strip():
        sys.exit("Error: empty input — nothing sealed.")
    if len(secret) > MAX_SECRET_BYTES:
        sys.exit(f"Error: input is {len(secret)} bytes (cap {MAX_SECRET_BYTES}). "
                 f"Seal files with --file, or split the secret.")
    return secret


# --- commands -------------------------------------------------------------------
def cmd_seal(args):
    check_name(args.name)
    if args.wipe_source and not args.file:
        sys.exit("Error: --wipe-source requires --file (there is no source "
                 "file to delete when sealing from paste/stdin).")
    if args.file and _is_protected(Path(args.file)):
        sys.exit("Error: refusing to seal the vault file itself — "
                 "that would encrypt the vault into itself.")
    vault = _load(for_write=True)
    if args.name in vault["entries"] and not args.force:
        sys.exit(f"Error: '{args.name}' already sealed. Use --force to replace.")
    secret = _read_secret(args)
    entropy = _entropy_for(args.name)
    blob_bytes = protect(secret, args.name, entropy)
    if args.file and args.wipe_source:
        # Verify the seal round-trips BEFORE deleting the only plaintext.
        try:
            verified = unprotect(blob_bytes, entropy) == secret
        except OSError:
            verified = False
        if not verified:
            sys.exit("Error: seal verification failed — refusing to delete "
                     "the plaintext source. Nothing was saved.")
    blob = base64.b64encode(blob_bytes).decode()
    vault["entries"][args.name] = {
        "blob": blob,
        "v": 2,
        "sealed": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    _save(vault)
    _audit("seal", args.name, "ok")
    if args.file and args.wipe_source:
        # Plain unlink (delete), NOT a secure erase: NTFS/SSD make
        # overwriting unreliable. Documented in README.
        try:
            Path(args.file).unlink()
        except OSError as e:
            sys.stderr.write(f"WARNING: sealed '{args.name}' but could not "
                             f"delete plaintext source {args.file} ({e}).\n")
            print(f"Sealed '{args.name}' (source NOT deleted — delete it yourself).")
        else:
            print(f"Sealed '{args.name}' and deleted plaintext source {args.file}")
    else:
        print(f"Sealed '{args.name}'.")


def cmd_list(_args):
    vault = _load()
    if not vault["entries"]:
        print("Vault is empty.")
    for name, meta in sorted(vault["entries"].items()):
        print(f"{name}  (sealed {meta.get('sealed', '?')})")


def cmd_unseal(args):
    check_name(args.name)
    vault = _load()
    entry = vault["entries"].get(args.name)
    if entry is None:
        sys.exit(f"Error: no entry named '{args.name}'.")
    try:
        blob = base64.b64decode(entry["blob"])
    except (base64.binascii.Error, ValueError):
        sys.exit("Error: stored blob is not valid base64 — vault file may be corrupt.")
    # v2 entries are entropy-bound to their name; v1 (no "v") = no entropy.
    entropy = _entropy_for(args.name) if entry.get("v") == 2 else None
    try:
        plaintext = unprotect(blob, entropy)
    except OSError as e:
        _audit("unseal", args.name, "decrypt-failed")
        sys.exit(f"Error: decryption failed ({e}).")
    if args.to_file:
        dest = Path(args.to_file)
        if _is_protected(dest):
            sys.exit("Error: refusing to write plaintext over the vault file itself.")
        if dest.exists() and not args.force:
            sys.exit(f"Error: {dest} exists — refusing to overwrite plaintext "
                     f"onto an existing file. Use --force to override.")
        # temp-file + atomic replace: no check-then-write race, and a
        # pre-planted symlink gets replaced itself rather than followed.
        try:
            parent = dest.parent if str(dest.parent) else Path(".")
            tmp = tempfile.NamedTemporaryFile("wb", dir=str(parent), delete=False)
            try:
                tmp.write(plaintext)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp.close()
                os.replace(tmp.name, dest)
            except BaseException:
                # Close BEFORE unlink (see _save): an open temp file
                # cannot be deleted on Windows and would orphan plaintext.
                try:
                    tmp.close()
                except Exception:
                    pass
                try:
                    os.unlink(tmp.name)
                except OSError:
                    pass
                raise
        except OSError as e:
            sys.exit(f"Error: cannot write {dest} ({e}).")
        _audit("unseal", args.name, f"to-file {dest.name}")
        print(f"Wrote plaintext to {args.to_file} — delete it when done.")
    else:
        _audit("unseal", args.name, "to-stdout")
        sys.stderr.write("WARNING: printing a secret to the terminal.\n")
        sys.stdout.buffer.write(plaintext + b"\n")


def cmd_wipe(args):
    check_name(args.name)
    vault = _load(for_write=True)
    if args.name not in vault["entries"]:
        sys.exit(f"Error: no entry named '{args.name}'.")
    del vault["entries"][args.name]
    _save(vault)
    _audit("wipe", args.name, "ok")
    print(f"Wiped '{args.name}'.")


def main():
    p = argparse.ArgumentParser(description="DPAPI-sealed secret vault")
    sub = p.add_subparsers(dest="cmd", required=True)

    seal = sub.add_parser("seal")
    seal.add_argument("name")
    seal.add_argument("--file")
    seal.add_argument("--stdin", action="store_true")
    seal.add_argument("--wipe-source", action="store_true")
    seal.add_argument("--force", action="store_true")
    seal.set_defaults(func=cmd_seal)

    lst = sub.add_parser("list")
    lst.set_defaults(func=cmd_list)

    un = sub.add_parser("unseal")
    un.add_argument("name")
    un.add_argument("--to-file")
    un.add_argument("--force", action="store_true")
    un.set_defaults(func=cmd_unseal)

    wipe = sub.add_parser("wipe")
    wipe.add_argument("name")
    wipe.set_defaults(func=cmd_wipe)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
