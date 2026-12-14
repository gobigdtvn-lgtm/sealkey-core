"""test_vault_generated.py - self-contained tests for vault.py (Windows only).

Never touches the real vault: VAULT and AUDIT_LOG are patched to temp dirs
before any operation, and a guard asserts this.
"""
import base64
import io
import json
import os
import shutil
import sys
import tempfile
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vault  # noqa: E402

REAL_DIR = os.path.normcase(os.path.dirname(os.path.abspath(vault.__file__)))
SECRET = b"sk-live-TESTSECRET-9f8e7d6c5b4a3210"


class Result:
    def __init__(self):
        self.code = 0
        self.out = b""
        self.err = b""
        self.exc = None


def _wrap_out():
    return io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)


def run(argv, stdin_bytes=b""):
    """Run vault.main() with argv; capture stdout/stderr bytes, exit code, exception."""
    r = Result()
    old = (sys.argv, sys.stdin, sys.stdout, sys.stderr)
    out, err = _wrap_out(), _wrap_out()
    sys.argv = ["vault.py"] + list(argv)
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin_bytes), encoding="utf-8")
    sys.stdout, sys.stderr = out, err
    try:
        vault.main()
    except SystemExit as e:
        if e.code is None or e.code == 0:
            r.code = 0
        elif isinstance(e.code, int):
            r.code = e.code
        else:
            r.code = 1
            err.write(str(e.code) + "\n")
    except BaseException as e:  # noqa: BLE001
        r.exc = e
        r.code = 1
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        r.out = out.buffer.getvalue()
        r.err = err.buffer.getvalue()
        sys.argv, sys.stdin, sys.stdout, sys.stderr = old
    return r


class Env:
    """Temp sandbox with VAULT/AUDIT_LOG patched before any operation."""

    def __enter__(self):
        self.dir = tempfile.mkdtemp(prefix="vault_test_")
        self.old = (vault.VAULT, vault.AUDIT_LOG)
        vault.VAULT = vault.Path(self.dir) / "vault.enc"
        vault.AUDIT_LOG = vault.Path(self.dir) / "vault_audit.log"
        assert os.path.normcase(str(vault.VAULT.parent)) != REAL_DIR, "unsafe: real dir"
        assert os.path.normcase(str(vault.AUDIT_LOG.parent)) != REAL_DIR, "unsafe: real dir"
        return self

    def __exit__(self, *a):
        vault.VAULT, vault.AUDIT_LOG = self.old
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, data):
        p = self.path(name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def seal(self, name="mykey", data=SECRET, *extra):
        self._n = getattr(self, "_n", 0) + 1
        src = self.write("src_%d.bin" % self._n, data)
        return run(["seal", name, "--file", src] + list(extra))

    def entries(self):
        if not vault.VAULT.exists():
            return {}
        return json.loads(vault.VAULT.read_text())["entries"]


def test_roundtrip():
    with Env() as e:
        r = e.seal()
        assert r.code == 0 and r.exc is None, "seal failed: %r %r" % (r.err, r.exc)
        r = run(["unseal", "mykey"])
        assert r.exc is None and r.code == 0, "unseal failed: %r" % (r.exc,)
        assert r.out == SECRET + b"\n", "roundtrip mismatch: %r" % r.out
        out_file = e.path("out.bin")
        r = run(["unseal", "mykey", "--to-file", out_file])
        assert r.code == 0
        with open(out_file, "rb") as f:
            assert f.read() == SECRET, "to-file mismatch"


def test_list_names_only():
    with Env() as e:
        assert e.seal("alpha").code == 0
        assert e.seal("beta-2").code == 0
        r = run(["list"])
        assert r.code == 0 and r.exc is None
        text = r.out.decode("utf-8", "replace")
        assert "alpha" in text and "beta-2" in text, "names missing: %r" % text
        assert SECRET not in r.out and SECRET not in r.err, "secret in list output"
        blob = e.entries()["alpha"]["blob"]
        assert blob not in text, "blob shown in list"


def test_duplicate_without_force():
    with Env() as e:
        assert e.seal("dup", SECRET).code == 0
        before = e.entries()["dup"]["blob"]
        r = e.seal("dup", b"another-secret-value")
        assert r.code != 0, "duplicate seal should fail"
        assert e.entries()["dup"]["blob"] == before, "entry changed despite failure"
        r = e.seal("dup", b"another-secret-value", "--force")
        assert r.code == 0, "--force should succeed"
        assert e.entries()["dup"]["blob"] != before, "--force did not replace"


def test_empty_input_rejected():
    with Env() as e:
        r = run(["seal", "empty1"], stdin_bytes=b"EOF\n")
        assert r.code != 0, "empty paste should be rejected"
        r = run(["seal", "empty2"], stdin_bytes=b"")
        assert r.code != 0, "empty stdin should be rejected"
        p = e.write("empty.txt", b"")
        r = run(["seal", "empty3", "--file", p])
        assert r.code != 0, "empty file should be rejected"
        p = e.write("ws.txt", b"  \r\n\t\n")
        r = run(["seal", "empty4", "--file", p])
        assert r.code != 0, "whitespace-only file should be rejected"
        assert e.entries() == {}, "empty seal created entries: %r" % list(e.entries())


def test_bad_names_rejected():
    bad = ["", "-leading", "_leading", "has space", "a/b", "..\\x", "../x",
           "x" * 65, "semi;colon", "uni\u00e9"]
    with Env() as e:
        for name in bad:
            r = e.seal(name)
            assert r.code != 0, "bad name accepted: %r" % name
        assert e.entries() == {}, "bad names stored: %r" % list(e.entries())
        r = e.seal("x" * 64)
        assert r.code == 0, "64-char name should be valid"


def test_tampered_blob():
    with Env() as e:
        assert e.seal("tamper").code == 0
        data = json.loads(vault.VAULT.read_text())
        raw = bytearray(base64.b64decode(data["entries"]["tamper"]["blob"]))
        for i in range(len(raw) // 2, min(len(raw), len(raw) // 2 + 16)):
            raw[i] ^= 0xFF
        data["entries"]["tamper"]["blob"] = base64.b64encode(bytes(raw)).decode()
        vault.VAULT.write_text(json.dumps(data))
        r = run(["unseal", "tamper"])
        # CLI contract: clean nonzero exit, human-readable error on stderr,
        # nothing secret anywhere (OSError is converted to SystemExit by design).
        assert r.exc is None, "unexpected traceback: %r" % (r.exc,)
        assert r.code != 0, "tampered blob should fail"
        assert b"decryption failed" in r.err, "expected clean error, got %r" % r.err
        assert SECRET not in r.out and SECRET not in r.err, "secret leaked on tamper"
        assert r.out == b"", "stdout not empty on tamper"


def test_to_file_no_overwrite():
    with Env() as e:
        assert e.seal("tf").code == 0
        target = e.write("existing.txt", b"PRECIOUS")
        r = run(["unseal", "tf", "--to-file", target])
        assert r.code != 0, "overwrite without --force should fail"
        with open(target, "rb") as f:
            assert f.read() == b"PRECIOUS", "existing file was overwritten"
        r = run(["unseal", "tf", "--to-file", target, "--force"])
        assert r.code == 0, "--force overwrite should succeed"
        with open(target, "rb") as f:
            assert f.read() == SECRET, "--force did not write secret"


def test_wipe():
    with Env() as e:
        assert e.seal("w1").code == 0
        assert e.seal("w2").code == 0
        r = run(["wipe", "w1"])
        assert r.code == 0 and r.exc is None
        assert "w1" not in e.entries() and "w2" in e.entries()
        r = run(["unseal", "w1"])
        assert r.code != 0, "unseal of wiped entry should fail"
        r = run(["wipe", "w1"])
        assert r.code != 0, "wiping missing entry should fail"


def test_secret_not_leaked():
    with Env() as e:
        captured = b""
        r = e.seal("leak")
        captured += r.out + r.err
        r = run(["seal", "leak2"], stdin_bytes=SECRET + b"\nEOF\n")
        captured += r.out + r.err
        r = run(["list"])
        captured += r.out + r.err
        r = run(["wipe", "leak2"])
        captured += r.out + r.err
        r = run(["unseal", "leak", "--to-file", e.path("o.bin")])
        captured += r.out + r.err
        forms = [SECRET, base64.b64encode(SECRET), SECRET.hex().encode()]
        vault_bytes = vault.VAULT.read_bytes()
        audit_bytes = vault.AUDIT_LOG.read_bytes() if vault.AUDIT_LOG.exists() else b""
        for f in forms:
            assert f not in vault_bytes, "secret in vault file"
            assert f not in audit_bytes, "secret in audit log"
            assert f not in captured, "secret in captured stdout/stderr"


def test_corrupt_entry_skipped():
    with Env() as e:
        assert e.seal("good").code == 0
        data = json.loads(vault.VAULT.read_text())
        data["entries"]["evil\nINJECTED"] = {"blob": "!!!not-base64!!!", "sealed": "yesterday"}
        data["entries"]["good2"] = {"blob": 12345, "sealed": "now"}
        vault.VAULT.write_text(json.dumps(data))
        r = run(["list"])
        assert r.code == 0, "one bad entry should not brick list: %r" % (r.err,)
        text = r.out.decode("utf-8", "replace")
        assert "good" in text, "valid entry missing: %r" % text
        assert "INJECTED" not in text, "malformed name printed"
        assert "Traceback" not in r.err.decode("utf-8", "replace"), "traceback shown"


def test_self_paths_refused():
    with Env() as e:
        assert e.seal("victim").code == 0
        before = vault.VAULT.read_bytes()
        r = run(["seal", "x", "--file", str(vault.VAULT), "--wipe-source"])
        assert r.code != 0, "sealing the vault file itself should fail"
        assert vault.VAULT.read_bytes() == before, "vault file was modified"
        assert vault.VAULT.exists(), "vault file was deleted!"
        r = run(["unseal", "victim", "--to-file", str(vault.VAULT), "--force"])
        assert r.code != 0, "unsealing over the vault file should fail"
        assert vault.VAULT.read_bytes() == before, "vault file was overwritten"


def test_blob_swap_fails():
    # v2 blobs are entropy-bound to the entry name: swapping two
    # entries' blobs in vault.enc must fail to decrypt (audit finding 3).
    with Env() as e:
        assert e.seal("prod").code == 0
        assert e.seal("testx", b"other-secret-value-12345").code == 0
        data = json.loads(vault.VAULT.read_text())
        assert data["entries"]["prod"].get("v") == 2, "new seals should be v2"
        data["entries"]["prod"]["blob"], data["entries"]["testx"]["blob"] = (
            data["entries"]["testx"]["blob"], data["entries"]["prod"]["blob"])
        vault.VAULT.write_text(json.dumps(data))
        r = run(["unseal", "prod"])
        assert r.code != 0 and r.out == b"", "swapped blob decrypted: %r" % r.out


def test_malformed_blocks_write_not_read():
    # Read paths skip malformed entries; write paths refuse so a save
    # cannot silently delete them (audit finding 2).
    with Env() as e:
        assert e.seal("good").code == 0
        data = json.loads(vault.VAULT.read_text())
        data["entries"]["bad entry"] = {"blob": "eA==", "sealed": "now"}
        vault.VAULT.write_text(json.dumps(data))
        before = vault.VAULT.read_bytes()
        r = run(["unseal", "good"])
        assert r.code == 0 and r.out == SECRET + b"\n", "read blocked: %r %r" % (r.exc, r.err)
        r = e.seal("another")
        assert r.code != 0, "seal should refuse to modify vault with malformed entries"
        assert vault.VAULT.read_bytes() == before, "vault changed despite refusal"
        r = run(["wipe", "good"])
        assert r.code != 0, "wipe should refuse while malformed entries exist"
        assert vault.VAULT.read_bytes() == before, "vault changed despite refusal"


def test_wipe_source_rules():
    # --wipe-source without --file is an error; with --file the source is
    # deleted only after a verified seal (audit finding 5).
    with Env() as e:
        r = run(["seal", "ws1", "--wipe-source"], stdin_bytes=SECRET + b"\n")
        assert r.code != 0, "--wipe-source without --file should fail"
        assert e.entries() == {}, "entry stored despite bad flags"
        src = e.write("keyfile.json", SECRET)
        r = run(["seal", "ws2", "--file", src, "--wipe-source"])
        assert r.code == 0, "verified seal+wipe failed: %r %r" % (r.exc, r.err)
        assert not os.path.exists(src), "source not deleted after verified seal"
        r = run(["unseal", "ws2"])
        assert r.out == SECRET + b"\n", "sealed value mismatch after wipe-source"


def test_v1_entry_still_unseals():
    # Legacy v1 entries (no "v" key, no entropy) must still decrypt so
    # pre-upgrade vaults keep working (round-2 audit, call 2 finding 1).
    # Their known weakness (blobs are swappable) is documented, not fixed.
    with Env() as e:
        blob = base64.b64encode(vault.protect(SECRET, "legacy", None)).decode()
        vault.VAULT.write_text(json.dumps({
            "version": 1,
            "entries": {"legacy": {"blob": blob, "sealed": "2024-01-01T00:00:00+00:00"}},
        }))
        r = run(["unseal", "legacy"])
        assert r.code == 0 and r.out == SECRET + b"\n", "v1 entry failed: %r %r" % (r.exc, r.err)


def test_top_level_corruption_refused():
    # A wholly corrupt vault file (bad JSON / wrong shape) must fail
    # closed with a clean error and leave the file byte-identical,
    # never a traceback or a silent reset to an empty vault
    # (round-2 audit, call 2 finding 2).
    with Env() as e:
        for garbage in (b"{not json at all", b'{"version": 99, "entries": {}}',
                        b'{"version": 1, "entries": [1, 2]}', b"\xff\xfe\x00bad"):
            vault.VAULT.write_bytes(garbage)
            for argv in (["list"], ["unseal", "anything"], ["wipe", "anything"]):
                r = run(argv)
                assert r.exc is None, "traceback on corrupt vault: %r %r" % (argv, r.exc)
                assert r.code != 0, "corrupt vault accepted for %r" % (argv,)
                assert vault.VAULT.read_bytes() == garbage, "corrupt vault was modified"


def test_vault_read_as_utf8():
    # _save writes UTF-8; _load must read UTF-8 explicitly, not the
    # locale codepage (cp1252 on US Windows), or a hand-edited
    # non-ASCII "sealed" stamp mojibakes (round-2 audit, call 3 minor).
    with Env() as e:
        assert e.seal("good").code == 0
        data = json.loads(vault.VAULT.read_text(encoding="utf-8"))
        data["entries"]["good"]["sealed"] = "café"
        vault.VAULT.write_text(json.dumps(data, ensure_ascii=False),
                               encoding="utf-8")
        r = run(["list"])
        assert r.code == 0, "list failed on UTF-8 vault: %r" % (r.err,)
        assert "café" in r.out.decode("utf-8"), "UTF-8 stamp mangled: %r" % r.out


def test_undecodable_blob_quarantined():
    # An entry whose blob is a string but not decodable base64 is
    # malformed: reads skip it, writes refuse, good entries still
    # unseal (round-2 audit, call 4c).
    with Env() as e:
        assert e.seal("good").code == 0
        data = json.loads(vault.VAULT.read_text(encoding="utf-8"))
        data["entries"]["badblob"] = {"blob": "!!!not-base64!!!", "sealed": "now"}
        data["entries"]["emptyblob"] = {"blob": "", "sealed": "now"}
        vault.VAULT.write_text(json.dumps(data))
        before = vault.VAULT.read_bytes()
        r = run(["list"])
        assert r.code == 0 and "badblob" not in r.out.decode("utf-8", "replace")
        r = run(["unseal", "badblob"])
        assert r.code != 0 and r.exc is None, "bad blob must fail cleanly: %r" % (r.exc,)
        r = run(["unseal", "good"])
        assert r.code == 0 and r.out == SECRET + b"\n", "good entry blocked: %r" % (r.err,)
        r = e.seal("another")
        assert r.code != 0, "seal must refuse while undecodable blobs exist"
        assert vault.VAULT.read_bytes() == before, "vault changed despite refusal"


def test_oversize_rejected():
    with Env() as e:
        big = b"A" * (vault.MAX_SECRET_BYTES + 1)
        r = e.seal("big", big)
        assert r.code != 0, "oversize secret should be rejected"
        assert e.entries() == {}, "oversize seal stored something"


def main():
    tests = [
        ("roundtrip", test_roundtrip),
        ("list shows names only", test_list_names_only),
        ("duplicate seal without --force fails", test_duplicate_without_force),
        ("empty input rejected", test_empty_input_rejected),
        ("bad entry names rejected", test_bad_names_rejected),
        ("tampered blob raises clean OSError", test_tampered_blob),
        ("unseal --to-file refuses overwrite", test_to_file_no_overwrite),
        ("wipe removes entry", test_wipe),
        ("secret appears nowhere", test_secret_not_leaked),
        ("corrupt entry skipped, vault usable", test_corrupt_entry_skipped),
        ("vault file itself is off-limits", test_self_paths_refused),
        ("oversize secrets rejected", test_oversize_rejected),
        ("swapped v2 blobs fail (entropy binding)", test_blob_swap_fails),
        ("malformed entries block writes, not reads", test_malformed_blocks_write_not_read),
        ("--wipe-source requires --file, verifies first", test_wipe_source_rules),
        ("v1 entries still unseal (legacy compat)", test_v1_entry_still_unseals),
        ("corrupt vault file refused, never reset", test_top_level_corruption_refused),
        ("vault file read as UTF-8, not locale codepage", test_vault_read_as_utf8),
        ("undecodable base64 blob quarantined at load", test_undecodable_blob_quarantined),
    ]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS: %s" % name)
        except AssertionError as ex:
            failed += 1
            print("FAIL: %s -- %s" % (name, ex))
        except Exception:
            failed += 1
            print("FAIL: %s -- unexpected exception" % name)
            traceback.print_exc()
    print("%d/%d passed" % (len(tests) - failed, len(tests)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
