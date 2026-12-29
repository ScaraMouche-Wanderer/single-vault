"""Privileged implementation. Install root-owned; never execute from a user-writable path as a helper."""
from __future__ import annotations
import contextlib
import fcntl
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile

STATE = Path('/var/lib/single-vault')
RUNTIME = Path('/run/single-vault')
CONFIG = STATE / 'owner.json'
CIPHER = STATE / 'encrypted'
KEY = STATE / 'key'
FILES = RUNTIME / 'Files'
FSNAME = 'single-vault'


def run(argv, **kwargs):
    # Daemon children may retain stdout/stderr. Pipes would keep communicate()
    # waiting for EOF even after the successful launcher exits. Regular temporary
    # files let us wait for the launcher without waiting for the daemon's lifetime.
    with tempfile.TemporaryFile(mode='w+') as stdout, tempfile.TemporaryFile(mode='w+') as stderr:
        result = subprocess.run(argv, stdout=stdout, stderr=stderr, text=True,
                                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}, **kwargs)
        stdout.seek(0)
        stderr.seek(0)
        result.stdout = stdout.read()
        result.stderr = stderr.read()
        result.check_returncode()
        return result


def secure_directory(path: Path, mode: int):
    """Reject preexisting symlinks or directories writable by non-root users."""
    try:
        path.mkdir(mode=mode)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError(f'Unsafe directory: {path}')
    os.chmod(path, mode)


def owner():
    info = CONFIG.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise RuntimeError('Unsafe vault owner configuration.')
    data = json.loads(CONFIG.read_text())
    if type(data.get('uid')) is not int or type(data.get('gid')) is not int or data['uid'] < 1000:
        raise RuntimeError('Invalid vault owner configuration.')
    return data


def authorize():
    if os.geteuid() != 0:
        raise RuntimeError('Use the installed authentication helper.')
    data = owner()
    caller = os.environ.get('PKEXEC_UID', '')
    if caller != str(data['uid']):
        raise RuntimeError('This vault belongs to a different account.')
    return data


def mount_record(path=None, mountinfo=None):
    path = FILES if path is None else path
    contents = Path('/proc/self/mountinfo').read_text() if mountinfo is None else mountinfo
    for line in contents.splitlines():
        fields = line.split()
        if len(fields) < 7:
            continue
        # Fixed system paths contain no spaces; reject any foreign mount at the target.
        if fields[4] == str(path):
            tail = fields[fields.index('-') + 1:]
            return {'type': tail[0], 'source': tail[1], 'options': fields[5]} if len(tail) >= 2 else None
    return None


def is_ours(record):
    return bool(record and record['type'] == 'fuse.gocryptfs' and record['source'] == FSNAME)


@contextlib.contextmanager
def exclusive():
    secure_directory(RUNTIME, 0o755)
    fd = os.open(RUNTIME / 'operation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise RuntimeError('Unsafe operation lock.')
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def initialize(uid, gid):
    """Only invoked by the sudo installer. Never replaces an existing key or vault."""
    if os.geteuid() != 0 or type(uid) is not int or uid < 1000 or type(gid) is not int or gid < 0:
        raise RuntimeError('A regular account and administrator setup are required.')
    secure_directory(STATE, 0o700)
    if CONFIG.exists():
        if owner() != {'uid': uid, 'gid': gid}:
            raise RuntimeError('A vault already exists for a different account.')
        if not KEY.is_file() or not (CIPHER / 'gocryptfs.conf').is_file():
            raise RuntimeError('Existing vault is incomplete. Restore its backup; no data was replaced.')
        return
    if list(STATE.iterdir()):
        raise RuntimeError('Incomplete setup found. Refusing to overwrite existing data.')
    secure_directory(CIPHER, 0o700)
    fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(secrets.token_hex(32) + '\n')
        stream.flush()
        os.fsync(stream.fileno())
    # Suppress init output: gocryptfs may print a recovery master key.
    run(['/usr/bin/gocryptfs', '-q', '-init', '-passfile', str(KEY), str(CIPHER)], timeout=90)
    fd = os.open(CONFIG, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump({'uid': uid, 'gid': gid}, stream)
    with exclusive():
        secure_directory(FILES, 0o000)


def unlock(data):
    with exclusive():
        record = mount_record()
        if record:
            if not is_ours(record):
                raise RuntimeError('An unexpected filesystem occupies the vault location.')
            return 'Already unlocked.'
        secure_directory(FILES, 0o000)
        keyinfo = KEY.lstat()
        if not stat.S_ISREG(keyinfo.st_mode) or keyinfo.st_uid != 0 or keyinfo.st_mode & 0o077:
            raise RuntimeError('Unsafe encryption key permissions.')
        # Backing files remain root-owned. FUSE presents plaintext ownership to the vault user.
        run(['/usr/bin/gocryptfs', '-q', '-allow_other',
             '-force_owner', f"{data['uid']}:{data['gid']}", '-noexec', '-nodev',
             '-ko', 'nosuid,default_permissions', '-idle', '15m', '-fsname', FSNAME,
             '-passfile', str(KEY), str(CIPHER), str(FILES)], timeout=90)
        if not is_ours(mount_record()):
            raise RuntimeError('The vault did not mount successfully.')
        return 'Unlocked.'


def lock():
    with exclusive():
        record = mount_record()
        if not record:
            secure_directory(FILES, 0o000)
            return 'Already locked.'
        if not is_ours(record):
            raise RuntimeError('Refusing to unmount an unexpected filesystem.')
        try:
            # Never lazy-unmount: existing file handles must not retain hidden access.
            run(['/usr/bin/umount', '--', str(FILES)], timeout=20)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError('Vault is still unlocked. Close files and any terminal using it, then try Lock again.') from exc
        if mount_record():
            raise RuntimeError('Vault is still mounted; locking was not completed.')
        secure_directory(FILES, 0o000)
        return 'Locked.'


def main(action):
    os.umask(0o077)
    try:
        data = authorize()
        if action == 'unlock':
            message = unlock(data)
        elif action == 'lock':
            message = lock()
        else:
            raise RuntimeError('Unknown action.')
        print(message)
        return 0
    except subprocess.TimeoutExpired:
        print('Vault operation timed out. Check its status before trying again.')
    except subprocess.CalledProcessError:
        print('The encryption backend failed. Ask an administrator to check gocryptfs and FUSE; existing files were not replaced.')
    except (OSError, ValueError, RuntimeError) as exc:
        print(str(exc))
    return 1


if __name__ == '__main__':
    import sys
    if len(sys.argv) != 2:
        raise SystemExit('One fixed operation is required.')
    raise SystemExit(main(sys.argv[1]))
