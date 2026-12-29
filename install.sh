#!/bin/bash
set -euo pipefail
[[ $EUID -eq 0 && ${SUDO_UID:-0} -ge 1000 ]] || { echo 'Run using sudo bash install.sh from your regular account.' >&2; exit 1; }
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
for program in gocryptfs pkexec setpriv umount python3; do
    command -v "$program" >/dev/null || { echo "Missing dependency: $program" >&2; exit 1; }
done
[[ -c /dev/fuse ]] || { echo 'FUSE device missing. Run this on the laptop, outside the restricted agent environment.' >&2; exit 1; }
/usr/bin/python3 -I -c 'import gi; gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1")'
install -d -o root -g root -m 755 /usr/local/lib/single-vault /usr/local/libexec /usr/local/bin
install -o root -g root -m 644 "$source_dir/backend.py" "$source_dir/app.py" "$source_dir/integration.py" "$source_dir/monitor.py" /usr/local/lib/single-vault/
install -d -o root -g root -m 755 /usr/local/lib/single-vault/assets /usr/local/share/icons/hicolor/scalable/apps
install -o root -g root -m 644 "$source_dir/assets/vault.svg" "$source_dir/assets/style.css" /usr/local/lib/single-vault/assets/
install -o root -g root -m 644 "$source_dir/assets/vault.svg" /usr/local/share/icons/hicolor/scalable/apps/local.singlevault.App.svg
# The installed, root-owned directory is the only extra import path.
/usr/bin/python3 -I -c 'import sys; sys.path.insert(0,"/usr/local/lib/single-vault"); import integration; raise SystemExit(integration.main(*sys.argv[1:]))' "$SUDO_UID" "$SUDO_GID"
/usr/bin/python3 -I -c 'import sys; sys.path.insert(0,"/usr/local/lib/single-vault"); import backend; backend.initialize(int(sys.argv[1]),int(sys.argv[2]))' "$SUDO_UID" "$SUDO_GID"
for action in unlock lock; do
    cat > "/usr/local/libexec/single-vault-$action" <<WRAPPER
#!/bin/sh
[ "\$#" -eq 0 ] || exit 2
exec /usr/bin/python3 -I -c 'import sys; sys.path.insert(0,"/usr/local/lib/single-vault"); import backend; raise SystemExit(backend.main("$action"))'
WRAPPER
    chown root:root "/usr/local/libexec/single-vault-$action"
    chmod 755 "/usr/local/libexec/single-vault-$action"
done
install -d -m 755 /usr/share/polkit-1/actions
install -o root -g root -m 644 "$source_dir/local.singlevault.policy" /usr/share/polkit-1/actions/local.singlevault.policy
cat > /usr/local/bin/single-vault <<'WRAPPER'
#!/bin/sh
exec /usr/bin/python3 -I /usr/local/lib/single-vault/app.py "$@"
WRAPPER
chown root:root /usr/local/bin/single-vault
chmod 755 /usr/local/bin/single-vault
install -d -m 755 /usr/local/share/applications
install -o root -g root -m 644 "$source_dir/local.singlevault.App.desktop" /usr/local/share/applications/
install -o root -g root -m 644 "$source_dir/single-vault-monitor.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now single-vault-monitor.service
printf '\nVault is ready. Open Vault from Applications.\n'
printf 'Unlock uses your Linux fingerprint/password authentication.\n'
printf 'Files: /run/single-vault/Files (only accessible while unlocked).\n'
printf 'The root-held encryption key is on this laptop; full-disk encryption is needed for offline theft protection.\n'
