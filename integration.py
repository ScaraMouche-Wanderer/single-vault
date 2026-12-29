"""Run as root on the real host; uses only disposable files and never the real vault."""
import contextlib
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import backend



def has_nested_mount(base):
    prefix = str(base) + '/'
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields = line.split()
        if len(fields) > 6 and (fields[4] == str(base) or fields[4].startswith(prefix)):
            return True
    return False


def recover_stale_test_mounts():
    # Recover only our known disposable mountpoints. Do not remove any files.
    for base in Path('/var/tmp').glob('single-vault-test-*'):
        if base.is_symlink() or not base.is_dir() or base.stat().st_uid != 0:
            continue
        path = base / 'mount' / 'Files'
        record = backend.mount_record(path=path)
        if backend.is_ours(record):
            backend.run(['/usr/bin/umount', '--', str(path)], timeout=20)
            print(f'Recovered stale test mount: {path}', flush=True)


@contextlib.contextmanager
def disposable_directory():
    base = Path(tempfile.mkdtemp(prefix='single-vault-test-', dir='/var/tmp'))
    completed = False
    try:
        yield str(base)
        completed = True
    finally:
        try:
            path = base / 'mount' / 'Files'
            if backend.is_ours(backend.mount_record(path=path)):
                backend.run(['/usr/bin/umount', '--', str(path)], timeout=20)
            if has_nested_mount(base):
                raise RuntimeError('a filesystem is still mounted')
            shutil.rmtree(base)
        except Exception as exc:
            # Never recursively remove through a live mount or hide the test failure.
            print(f'Test cleanup deferred; preserved {base}: {exc}', file=sys.stderr)
            if completed:
                raise RuntimeError(f'Test cleanup incomplete; preserved {base}') from exc

def main(uid, gid):
    if os.geteuid() != 0:
        raise SystemExit('Administrator access is required for the real filesystem tests.')
    if not Path('/dev/fuse').exists():
        print('SKIPPED: /dev/fuse is unavailable; mount/fingerprint tests cannot run here.')
        return 77
    uid, gid = int(uid), int(gid)
    if uid < 1000 or gid < 0:
        raise SystemExit('Use a regular account for permission tests.')
    user_prefix = ['/usr/bin/setpriv', f'--reuid={uid}', f'--regid={gid}', '--clear-groups', '/usr/bin/python3', '-I', '-c']
    def as_user(code, ok=True):
        result = subprocess.run(user_prefix + [code], capture_output=True, text=True)
        if ok and result.returncode:
            raise AssertionError(result.stderr)
        if not ok and result.returncode == 0:
            raise AssertionError('An operation that must be denied succeeded.')
        return result
    recover_stale_test_mounts()
    with disposable_directory() as temp:
        base = Path(temp)
        os.chmod(base, 0o711)
        backend.STATE = base/'state'
        backend.CONFIG = backend.STATE/'owner.json'
        backend.CIPHER = backend.STATE/'encrypted'
        backend.KEY = backend.STATE/'key'
        backend.RUNTIME = base/'mount'
        backend.FILES = backend.RUNTIME/'Files'
        backend.initialize(uid, gid)
        original_key = backend.KEY.read_bytes()
        backend.initialize(uid, gid)
        assert backend.KEY.read_bytes() == original_key, 'Repeat setup changed the key'
        print('PASS: encrypted vault initialization and repeat-setup preservation')
        p = repr(str(backend.FILES))
        as_user(f'from pathlib import Path; list(Path({p}).iterdir())', ok=False)
        for protected in (backend.KEY, backend.CIPHER/'gocryptfs.conf'):
            as_user(f'from pathlib import Path; Path({str(protected)!r}).read_bytes()', ok=False)
        as_user(f'import os; os.rmdir({p})', ok=False)
        print('PASS: locked files, encryption key and outer folder protected')
        wrong = base/'wrong-key'
        wrong.write_text('deliberately-wrong-password\n'); wrong.chmod(0o600)
        result = subprocess.run(['/usr/bin/gocryptfs','-q','-passfile',str(wrong),str(backend.CIPHER),str(backend.FILES)], capture_output=True, timeout=60)
        assert result.returncode != 0 and backend.mount_record() is None
        print('PASS: incorrect encryption password rejected')
        backend.unlock({'uid':uid, 'gid':gid})
        as_user(f'''from pathlib import Path
p=Path({p})
(p/'private.pdf').write_bytes(b'VAULT-PRIVATE-CONTENT-928361')
(p/'edit.txt').write_text('first')
(p/'edit.txt').write_text('edited')
(p/'edit.txt').rename(p/'renamed.txt')
assert (p/'renamed.txt').read_text()=='edited'
(p/'renamed.txt').unlink()
(p/'folder').mkdir()
(p/'folder').rmdir()
''')
        assert all(b'VAULT-PRIVATE-CONTENT-928361' not in path.read_bytes() for path in backend.CIPHER.rglob('*') if path.is_file())
        assert not (backend.CIPHER/'private.pdf').exists()
        as_user(f'import os; os.rmdir({p})', ok=False)
        print('PASS: create/edit/rename/delete inside; outer mount protected; ciphertext hides content and names')
        held = subprocess.Popen(user_prefix+[f"import sys; f=open({str(backend.FILES/'private.pdf')!r},'rb'); print('ready',flush=True); sys.stdin.read()"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert held.stdout.readline().strip() == 'ready'
            try:
                backend.lock()
            except RuntimeError as exc:
                assert 'still unlocked' in str(exc)
            else:
                raise AssertionError('Busy mount was incorrectly reported as locked')
            assert backend.is_ours(backend.mount_record())
        finally:
            held.communicate('', timeout=10)
        print('PASS: busy files prevent lock; no lazy-unmount or false locked state')
        backend.lock()
        as_user(f'from pathlib import Path; (Path({p})/"private.pdf").read_bytes()', ok=False)
        backend.unlock({'uid':uid,'gid':gid})
        as_user(f'from pathlib import Path; assert (Path({p})/"private.pdf").read_bytes()==b"VAULT-PRIVATE-CONTENT-928361"')
        backend.lock()
        print('PASS: locking denies access; reopening preserves the exact file')
    print('All real filesystem tests passed. Fingerprint/password authentication still requires your interactive check.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(*sys.argv[1:]))
