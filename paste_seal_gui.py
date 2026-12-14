"""paste_seal_gui.py — GUI key-paste window for the DPAPI vault.

The plaintext secret goes from the clipboard into a text box, gets sealed
with Windows DPAPI, and never touches chat, logs, or disk.
"""
import base64
import json
import sys
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import messagebox, ttk

sys.path.insert(0, str(Path(__file__).parent))
import vault  # reuse DPAPI protect() and vault file IO


class SealWindow:
    def __init__(self, entry_name: str):
        self.entry_name = entry_name
        self.root = tk.Tk()
        self.root.title("Seal API Key — crypto-agent")
        self.root.geometry("640x440")

        outer = ttk.Frame(self.root, padding=14)
        outer.pack(fill="both", expand=True)

        ttk.Label(outer, text=f"Paste the API key JSON below, then click Seal.",
                  font=("", 11, "bold")).pack(anchor="w")
        ttk.Label(outer, text="It is encrypted immediately with Windows DPAPI — decryptable "
                              "only by your Windows user on this machine. Nothing is sent "
                              "anywhere, and the plaintext never touches chat or disk.",
                  wraplength=600).pack(anchor="w", pady=(2, 8))

        self.text = tk.Text(outer, height=12, wrap="word",
                            font=("Consolas", 9), undo=False)
        self.text.pack(fill="both", expand=True)
        self.text.focus_set()

        self.status = ttk.Label(outer, text="", wraplength=600)
        self.status.pack(anchor="w", pady=(8, 2))

        buttons = ttk.Frame(outer)
        buttons.pack(anchor="e", pady=(4, 0))
        ttk.Button(buttons, text="Close", command=self.close).pack(side="right", padx=(8, 0))
        ttk.Button(buttons, text="Seal key", command=self.seal).pack(side="right")
        self.root.protocol("WM_DELETE_WINDOW", self.close)

    def _scrub(self):
        """Remove plaintext traces from widget + OS clipboard. Best-effort:
        Python strings are immutable, so in-memory copies may linger until GC."""
        try:
            self.text.delete("1.0", "end")
        except Exception:
            pass
        try:
            self.root.clipboard_clear()
        except Exception:
            pass

    def close(self):
        self._scrub()
        self.root.destroy()

    def seal(self):
        raw = self.text.get("1.0", "end").strip()
        if not raw:
            self.status.config(text="Nothing pasted yet.", foreground="black")
            return
        if len(raw.encode()) > vault.MAX_SECRET_BYTES:
            self.status.config(text="Refusing: pasted content exceeds the 1 MiB cap.",
                               foreground="red")
            return
        if not vault.valid_name(self.entry_name):
            self.status.config(text="Refusing: invalid entry name for this window.",
                               foreground="red")
            return
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            self.status.config(text=f"That didn't parse as JSON ({e}) — nothing sealed.",
                               foreground="red")
            return
        if not isinstance(data, dict) or not any(
                "key" in k.lower() or "secret" in k.lower() for k in data):
            self.status.config(text="JSON parsed, but no key/secret field found — this "
                                    "doesn't look like an API key file. Nothing sealed.",
                               foreground="red")
            return

        try:
            vault_data = vault._load(for_write=True)
            if self.entry_name in vault_data["entries"]:
                if not messagebox.askyesno(
                        "Replace seal?",
                        f"'{self.entry_name}' is already sealed. Replace it?"):
                    self.status.config(text="Nothing changed.", foreground="black")
                    return
            vault_data["entries"][self.entry_name] = {
                "blob": base64.b64encode(
                    vault.protect(raw.encode(), self.entry_name,
                                  vault._entropy_for(self.entry_name))).decode(),
                "v": 2,
                "sealed": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            vault._save(vault_data)
        except SystemExit as e:  # _load(for_write) refuses malformed vaults
            self._scrub()
            # e.code may embed malformed entry names (not secrets); the
            # pasted plaintext is not in it, but show only a generic text.
            self.status.config(
                text="Refusing: vault contains malformed entries or failed "
                     "validation — nothing sealed, input cleared. "
                     "Run 'python vault.py list' in a terminal for details.",
                foreground="red")
            return
        except Exception as e:  # never leave plaintext on screen after a failure
            self._scrub()
            self.status.config(text=f"Sealing failed ({e}) — input cleared, nothing stored.",
                               foreground="red")
            return
        self._scrub()
        self.status.config(
            text=f"[OK] Sealed '{self.entry_name}'. Widget and clipboard cleared. "
                 "You can close this window.",
            foreground="green")


def main():
    entry_name = sys.argv[1] if len(sys.argv) > 1 else "coinbase-cdp"
    SealWindow(entry_name).root.mainloop()


if __name__ == "__main__":
    main()
