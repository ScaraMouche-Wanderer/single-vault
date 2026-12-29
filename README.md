<p align="center">
  <img src="assets/banner.svg" width="100%" alt="SingleVault — Fingerprint and Password Encrypted Folder for Linux" />
</p>

<p align="center">
  <a href="#why-singlevault">Design</a> ·
  <a href="#locking-lifecycle">Locking Lifecycle</a> ·
  <a href="#keyboard-shortcuts">Shortcuts</a> ·
  <a href="#install">Install</a> ·
  <a href="#ecosystem">Ecosystem</a>
</p>

One private `gocryptfs` folder for documents, PDFs, images, and media — unlocked through Linux's native **polkit** dialog (**fingerprint first, login password fallback**). No extra master password to memorize, and zero fake "Locked" states when a file is still held open.

<p align="center">
  <img src="preview.png" width="46%" alt="SingleVault locked screen" />
  &nbsp;
  <img src="preview-hover.png" width="46%" alt="SingleVault hover state" />
</p>

---

## Why SingleVault

- **Root-owned outer parent**: Mounts at `/run/single-vault/Files` with encrypted backing under `/var/lib/single-vault/encrypted` — your normal account cannot accidentally rename or delete the vault container.
- **No silent policy caching**: Polkit authorization is required on every unlock.
- **Hardened mount flags**: Mounted with `noexec,nodev,nosuid` (strictly for documents/media).
- **Honest locking**: Never performs a lazy unmount. If an editor, player, or shell holds a file open, SingleVault reports the failure and retries cleanly every few seconds until closed.

---

## Locking Lifecycle

```mermaid
flowchart TD
    A[Launch Vault] --> B[Fingerprint / Password via polkit]
    B -->|Authorized| C[Mount gocryptfs at /run/single-vault/Files]
    C --> D[Auto-open Files window]
    D --> E{Lock trigger}
    E -->|Lock button / Ctrl+L| F[Normal unmount]
    E -->|Last Files tab closes| F
    E -->|Screen lock / logout / suspend| F
    E -->|15m idle timeout| F
    F -->|Busy file| G[Report & retry safely]
    F -->|Clean| H[Locked · key inaccessible]
```

- **Close vault windows & lock (`Ctrl+Shift+L`)** closes only GNOME Files windows currently viewing the vault (leaving other Files windows untouched), waits for active transfers, then locks normally.
- File-manager tracking uses **D-Bus signals**, not background polling.

---

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+U` | Unlock vault |
| `Ctrl+L` | Lock vault |
| `Ctrl+O` | Open vault folder in Files |
| `Ctrl+Shift+L` | Close vault Files windows & retry lock |

---

## Install

Requires **Linux** with `gocryptfs`, `fprintd` (optional, for fingerprint), `polkit`, **GTK 4**, **libadwaita**, and Python GObject.

```sh
git clone https://github.com/ScaraMouche-Wanderer/single-vault.git
cd single-vault
sudo bash ./install.sh
```

The installer runs real encryption, wrong-password, access-control, busy-file, and reopen tests on a disposable directory **before** creating your vault. An existing vault is never reinitialized.

---

## Ecosystem

[**latto-studio**](https://github.com/ScaraMouche-Wanderer/latto-studio) ·
[**latto-focus**](https://github.com/ScaraMouche-Wanderer/latto-focus) ·
[**dock-studio**](https://github.com/ScaraMouche-Wanderer/dock-studio) ·
[**sideclick**](https://github.com/ScaraMouche-Wanderer/sideclick) ·
[**gnome-shell-tweaks**](https://github.com/ScaraMouche-Wanderer/gnome-shell-tweaks)
