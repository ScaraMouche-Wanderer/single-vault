import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock
import xml.etree.ElementTree as ET

import pytest

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
import backend


def record(path='/run/single-vault/Files', kind='fuse.gocryptfs', source='single-vault'):
    return f'310 20 0:71 / {path} rw,nosuid,nodev - {kind} {source} rw,user_id=0,group_id=0\n'


def test_mount_identification_and_foreign_mount():
    assert backend.is_ours(backend.mount_record(mountinfo=record()))
    assert not backend.is_ours(backend.mount_record(mountinfo=record(kind='ext4', source='/dev/sda')))
    assert not backend.is_ours(backend.mount_record(mountinfo=record(source='other-vault')))
    assert backend.mount_record(mountinfo=record(path='/other')) is None
    assert backend.mount_record(mountinfo='') is None


@pytest.mark.parametrize('caller', ['', '0', '1001', '01000', '1000\n'])
def test_other_callers_denied(monkeypatch, caller):
    monkeypatch.setattr(backend.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(backend, 'owner', lambda: {'uid':1000, 'gid':1000})
    monkeypatch.setenv('PKEXEC_UID', caller)
    with pytest.raises(RuntimeError, match='different account'):
        backend.authorize()


def test_nonroot_cannot_authorize(monkeypatch):
    monkeypatch.setattr(backend.os, 'geteuid', lambda: 1000)
    with pytest.raises(RuntimeError, match='authentication helper'):
        backend.authorize()


def test_correct_pkexec_owner_accepted(monkeypatch):
    monkeypatch.setattr(backend.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(backend, 'owner', lambda: {'uid':1000,'gid':1000})
    monkeypatch.setenv('PKEXEC_UID','1000')
    assert backend.authorize()['uid'] == 1000


@pytest.mark.parametrize('mode,uid', [(stat.S_IFLNK|0o700,0), (stat.S_IFDIR|0o777,0), (stat.S_IFDIR|0o755,1000)])
def test_unsafe_runtime_directory_denied(monkeypatch, mode, uid):
    fake = Mock()
    fake.mkdir.side_effect=FileExistsError
    fake.lstat.return_value=SimpleNamespace(st_mode=mode,st_uid=uid)
    with pytest.raises(RuntimeError,match='Unsafe directory'):
        backend.secure_directory(fake,0o755)


@pytest.fixture
def operation(monkeypatch):
    import contextlib
    monkeypatch.setattr(backend,'exclusive',contextlib.nullcontext)
    monkeypatch.setattr(backend,'secure_directory',Mock())
    monkeypatch.setattr(backend,'run',Mock())


def test_busy_lock_does_not_claim_success(operation, monkeypatch):
    mounted={'type':'fuse.gocryptfs','source':'single-vault','options':'rw'}
    monkeypatch.setattr(backend,'mount_record',lambda:mounted)
    backend.run.side_effect=subprocess.CalledProcessError(32,['umount'])
    with pytest.raises(RuntimeError,match='still unlocked'):
        backend.lock()
    assert backend.run.call_args.args[0] == ['/usr/bin/umount','--',str(backend.FILES)]
    assert not backend.secure_directory.called


def test_foreign_mount_never_unmounted(operation, monkeypatch):
    monkeypatch.setattr(backend,'mount_record',lambda:{'type':'ext4','source':'/dev/test','options':'rw'})
    with pytest.raises(RuntimeError,match='unexpected filesystem'):
        backend.lock()
    backend.run.assert_not_called()


def test_foreign_mount_never_overmounted(operation, monkeypatch):
    monkeypatch.setattr(backend,'mount_record',lambda:{'type':'ext4','source':'/dev/test','options':'rw'})
    with pytest.raises(RuntimeError,match='unexpected filesystem'):
        backend.unlock({'uid':1000,'gid':1000})
    backend.run.assert_not_called()


def test_lock_checks_actual_mount_disappearance(operation, monkeypatch):
    monkeypatch.setattr(backend,'mount_record',lambda:{'type':'fuse.gocryptfs','source':'single-vault','options':'rw'})
    with pytest.raises(RuntimeError,match='still mounted'):
        backend.lock()


def test_successful_lock_hides_mountpoint(operation, monkeypatch):
    records=iter([{'type':'fuse.gocryptfs','source':'single-vault','options':'rw'},None])
    monkeypatch.setattr(backend,'mount_record',lambda:next(records))
    assert backend.lock()=='Locked.'
    backend.secure_directory.assert_called_once_with(backend.FILES,0o000)


def test_repeat_initialization_never_replaces_existing_key(monkeypatch, tmp_path):
    monkeypatch.setattr(backend.os,'geteuid',lambda:0)
    monkeypatch.setattr(backend,'secure_directory',Mock())
    state=tmp_path/'state'; state.mkdir(); (state/'encrypted').mkdir()
    (state/'owner.json').write_text('{}')
    (state/'key').write_text('preserve-this-secret')
    (state/'encrypted'/'gocryptfs.conf').write_text('existing-cipher-config')
    for name,value in [('STATE',state),('CONFIG',state/'owner.json'),('KEY',state/'key'),('CIPHER',state/'encrypted')]:
        monkeypatch.setattr(backend,name,value)
    monkeypatch.setattr(backend,'owner',lambda:{'uid':1000,'gid':1000})
    backend.initialize(1000,1000)
    assert (state/'key').read_text()=='preserve-this-secret'
    assert (state/'encrypted'/'gocryptfs.conf').read_text()=='existing-cipher-config'
    with pytest.raises(RuntimeError,match='different account'):
        backend.initialize(1001,1001)


def test_partial_setup_fails_closed(monkeypatch,tmp_path):
    monkeypatch.setattr(backend.os,'geteuid',lambda:0)
    monkeypatch.setattr(backend,'secure_directory',Mock())
    (tmp_path/'key').write_text('do-not-overwrite')
    monkeypatch.setattr(backend,'STATE',tmp_path)
    monkeypatch.setattr(backend,'CONFIG',tmp_path/'owner.json')
    with pytest.raises(RuntimeError,match='Refusing to overwrite'):
        backend.initialize(1000,1000)
    assert (tmp_path/'key').read_text()=='do-not-overwrite'


def test_unlock_requires_fresh_auth_policy():
    root=ET.parse(BASE/'local.singlevault.policy').getroot()
    unlock=root.find("action[@id='local.singlevault.unlock']")
    assert unlock.findtext('defaults/allow_active')=='auth_self'
    assert unlock.findtext('defaults/allow_any')=='no'
    assert unlock.findtext('defaults/allow_inactive')=='no'
    assert unlock.find('annotate').text=='/usr/local/libexec/single-vault-unlock'
    # Deliberately auth_self, not auth_self_keep: no cached unlock authorization.


def test_real_encryption_key_authentication(tmp_path):
    cipher=tmp_path/'cipher'; cipher.mkdir()
    mount=tmp_path/'plain'; mount.mkdir()
    key=tmp_path/'key'; key.write_text('disposable-test-secret-1234567890\n')
    wrong=tmp_path/'wrong'; wrong.write_text('wrong-password\n')
    backend.run(['/usr/bin/gocryptfs','-q','-init','-passfile',str(key),str(cipher)],timeout=60)
    config=json.loads((cipher/'gocryptfs.conf').read_text())
    assert config['EncryptedKey']
    assert key.read_text().strip() not in (cipher/'gocryptfs.conf').read_text()
    result=subprocess.run(['/usr/bin/gocryptfs','-q','-passfile',str(wrong),str(cipher),str(mount)],capture_output=True,text=True,timeout=60)
    assert result.returncode==12, result.stderr
    assert 'Password incorrect' in result.stderr
    # Password rekey validates the real old key without requiring a FUSE mount.
    backend.run(['/usr/bin/gocryptfs','-q','-passwd','-passfile',str(key),str(cipher)],input='new-disposable-secret\nnew-disposable-secret\n',timeout=60)
    assert json.loads((cipher/'gocryptfs.conf').read_text())['EncryptedKey'] != config['EncryptedKey']


def test_no_secret_in_process_arguments_or_output(operation,monkeypatch):
    records=iter([None,{'type':'fuse.gocryptfs','source':'single-vault','options':'rw'}])
    monkeypatch.setattr(backend,'mount_record',lambda:next(records))
    key=Mock(); key.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0)
    monkeypatch.setattr(backend,'KEY',key)
    assert backend.unlock({'uid':1000,'gid':1000})=='Unlocked.'
    args=backend.run.call_args.args[0]
    assert '-passfile' in args and '-masterkey' not in args
    assert '-force_owner' in args and '1000:1000' in args
    assert '-noexec' in args and 'nosuid,default_permissions' in args


def test_gi_ui_import_without_display():
    spec=importlib.util.spec_from_file_location('vault_ui',BASE/'app.py')
    ui=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ui)
    assert ui.APP_ID=='local.singlevault.App'
    assert ui.FILES==backend.FILES


def test_monitor_only_locks_and_retries_busy(monkeypatch):
    import monitor
    fake=Mock(side_effect=[RuntimeError('busy'), 'Locked.'])
    monkeypatch.setattr(monitor.backend,'lock',fake)
    monkeypatch.setattr(monitor,'pending',False)
    monitor.request_lock()
    assert monitor.pending
    monitor.retry()
    assert not monitor.pending
    assert fake.call_count==2


def test_mount_lookup_uses_current_configured_path(monkeypatch):
    monkeypatch.setattr(backend, 'FILES', Path('/var/tmp/disposable/mount/Files'))
    assert backend.is_ours(backend.mount_record(mountinfo=record(path=str(backend.FILES))))
    assert backend.mount_record(mountinfo=record()) is None


def test_daemon_inheriting_output_does_not_block_launcher(tmp_path):
    # Reproduce daemonizing tools: launcher exits, child keeps stdout/stderr open.
    import time
    pidfile=tmp_path/'child.pid'
    code='''import os,sys,time
pid=os.fork()
if pid:
    open(sys.argv[1], 'w').write(str(pid))
    print('launcher finished', flush=True)
    os._exit(0)
time.sleep(15)
os._exit(0)
'''
    start=time.monotonic()
    try:
        result=backend.run(['/usr/bin/python3','-I','-c',code,str(pidfile)],timeout=2)
        assert result.returncode==0
        assert 'launcher finished' in result.stdout
        assert time.monotonic()-start < 2
    finally:
        if pidfile.exists():
            import signal
            try:
                os.kill(int(pidfile.read_text()),signal.SIGTERM)
            except ProcessLookupError:
                pass


def test_captured_backend_errors_preserved():
    with pytest.raises(subprocess.CalledProcessError) as result:
        backend.run(['/usr/bin/python3','-I','-c',"import sys; print('diagnostic',file=sys.stderr); sys.exit(3)"],timeout=5)
    assert result.value.returncode==3
    assert result.value.stderr.strip()=='diagnostic'


def test_disposable_cleanup_never_removes_live_mount(monkeypatch,tmp_path):
    import integration
    base=tmp_path/'disposable'; base.mkdir()
    monkeypatch.setattr(integration.tempfile,'mkdtemp',lambda **_:str(base))
    monkeypatch.setattr(backend,'mount_record',lambda **_:{'type':'ext4','source':'/dev/foreign','options':'rw'})
    monkeypatch.setattr(integration,'has_nested_mount',lambda _:True)
    remove=Mock(); monkeypatch.setattr(integration.shutil,'rmtree',remove)
    with pytest.raises(RuntimeError,match='cleanup incomplete'):
        with integration.disposable_directory():
            pass
    remove.assert_not_called()
    assert base.exists()


def test_cleanup_does_not_mask_original_failure(monkeypatch,tmp_path):
    import integration
    base=tmp_path/'disposable'; base.mkdir()
    monkeypatch.setattr(integration.tempfile,'mkdtemp',lambda **_:str(base))
    monkeypatch.setattr(backend,'mount_record',lambda **_:{'type':'fuse.gocryptfs','source':'single-vault','options':'rw'})
    monkeypatch.setattr(backend,'run',Mock(side_effect=RuntimeError('busy')))
    with pytest.raises(ValueError,match='original failure'):
        with integration.disposable_directory():
            raise ValueError('original failure')
    assert base.exists()


@pytest.fixture
def close_ui(monkeypatch):
    spec=importlib.util.spec_from_file_location('vault_close_ui',BASE/'app.py')
    ui=importlib.util.module_from_spec(spec); spec.loader.exec_module(ui)
    app=SimpleNamespace(demo=False,busy=False,close_pending=False,message=Mock(),
                        operation=Mock(),open_folder=Mock(),refresh=Mock(),win=Mock(),startup_auth_pending=False)
    return ui, app


def test_closing_unlocked_window_locks_before_exit(close_ui,monkeypatch):
    ui,app=close_ui
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    assert ui.VaultApp.request_close(app) is True
    assert app.close_pending
    app.operation.assert_called_once_with('lock')
    app.win.destroy.assert_not_called()


def test_closing_locked_window_exits_directly(close_ui,monkeypatch):
    ui,app=close_ui
    monkeypatch.setattr(ui,'status',lambda:'locked')
    assert ui.VaultApp.request_close(app) is False
    app.operation.assert_not_called()


def test_close_during_authentication_waits(close_ui):
    ui,app=close_ui; app.busy=True
    assert ui.VaultApp.request_close(app) is True
    assert app.close_pending
    app.operation.assert_not_called()
    app.win.destroy.assert_not_called()


def test_confirmed_lock_closes_window(close_ui,monkeypatch):
    ui,app=close_ui; app.close_pending=True; app.busy=True
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.finish(app,'Locked.','lock')
    app.win.destroy.assert_called_once()
    assert not app.close_pending and not app.busy


def test_busy_lock_keeps_window_open(close_ui,monkeypatch):
    ui,app=close_ui; app.close_pending=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.finish(app,'Vault is still unlocked. Close files.','lock')
    app.win.destroy.assert_not_called()
    assert not app.close_pending
    assert 'window stayed open' in app.message.set_label.call_args.args[0]


def test_close_during_unlock_locks_new_mount(close_ui,monkeypatch):
    ui,app=close_ui; app.close_pending=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.finish(app,'Unlocked.','unlock')
    app.operation.assert_called_once_with('lock')
    app.win.destroy.assert_not_called()
    assert app.close_pending


def test_close_unknown_state_does_not_assume_locked(close_ui,monkeypatch):
    ui,app=close_ui
    monkeypatch.setattr(ui,'status',lambda:'unknown')
    assert ui.VaultApp.request_close(app) is True
    app.operation.assert_not_called()
    app.win.destroy.assert_not_called()


def test_fresh_launch_resets_existing_mount(close_ui,monkeypatch):
    ui,app=close_ui; app.session_unlocked=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.start_session(app)
    assert app.session_unlocked is False
    app.operation.assert_called_once_with('lock')


def test_fresh_launch_automatically_requests_authentication(close_ui,monkeypatch):
    ui,app=close_ui
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.start_session(app)
    assert app.session_unlocked is False
    app.operation.assert_called_once_with('unlock')


def test_previous_mount_cannot_open_files_without_new_auth(close_ui,monkeypatch):
    ui,app=close_ui; app.session_unlocked=False
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    launch=Mock(); monkeypatch.setattr(ui.Gio.AppInfo,'launch_default_for_uri',launch)
    ui.VaultApp.open_folder(app)
    launch.assert_not_called()


def test_only_successful_auth_grants_new_session_access(close_ui,monkeypatch):
    ui,app=close_ui; app.session_unlocked=False
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.finish(app,'Denied','unlock',False)
    assert not app.session_unlocked
    ui.VaultApp.finish(app,'Unlocked','unlock',True)
    assert app.session_unlocked
    ui.VaultApp.finish(app,'Locked','lock',True)
    assert not app.session_unlocked


def test_startup_reset_then_authenticates_after_lock(close_ui,monkeypatch):
    ui,app=close_ui; app.startup_auth_pending=True
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.finish(app,'Locked.','lock',True)
    app.operation.assert_called_once_with('unlock')
    assert not app.startup_auth_pending


def test_failed_startup_lock_does_not_authenticate(close_ui,monkeypatch):
    ui,app=close_ui; app.startup_auth_pending=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.finish(app,'Still busy.','lock',False)
    app.operation.assert_not_called()
    assert app.startup_auth_pending


def test_closing_during_startup_reset_does_not_reopen(close_ui,monkeypatch):
    ui,app=close_ui; app.startup_auth_pending=True; app.close_pending=True
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.finish(app,'Locked.','lock',True)
    app.operation.assert_not_called()
    app.win.destroy.assert_called_once()
    assert not app.startup_auth_pending


def test_cancelled_startup_auth_does_not_prompt_again(close_ui,monkeypatch):
    ui,app=close_ui; app.session_unlocked=False
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.finish(app,'Cancelled.','unlock',False)
    app.operation.assert_not_called()
    assert not app.session_unlocked


def test_preview_does_not_prompt_for_auth(close_ui,monkeypatch):
    ui,app=close_ui; app.demo=True
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.start_session(app)
    app.operation.assert_not_called()


def test_folder_location_matches_root_and_subfolders(close_ui):
    ui,_=close_ui
    assert ui.FolderWatcher.includes_vault(['file:///run/single-vault/Files'])
    assert ui.FolderWatcher.includes_vault(['file:///run/single-vault/Files/My%20Photos'])
    assert not ui.FolderWatcher.includes_vault(['file:///run/single-vault/Files-other'])
    assert not ui.FolderWatcher.includes_vault(['file:///home/voidnode'])


@pytest.fixture
def folder_watcher(close_ui):
    ui,_=close_ui
    watcher=object.__new__(ui.FolderWatcher)
    watcher.armed=True;watcher.seen=True;watcher.close_timer=0;watcher.open_timer=0
    watcher.on_closed=Mock();watcher.on_missing=Mock();watcher.disarm=Mock()
    return ui,watcher


def test_last_folder_closed_requests_lock(folder_watcher):
    ui,watcher=folder_watcher;watcher.locations=lambda:[]
    ui.FolderWatcher.confirm_closed(watcher)
    watcher.on_closed.assert_called_once()
    watcher.disarm.assert_called_once()


def test_other_vault_tab_prevents_lock(folder_watcher):
    ui,watcher=folder_watcher
    watcher.locations=lambda:['file:///run/single-vault/Files/Subfolder']
    ui.FolderWatcher.confirm_closed(watcher)
    watcher.on_closed.assert_not_called()


def test_navigation_away_then_back_does_not_lock(folder_watcher):
    ui,watcher=folder_watcher
    watcher.locations=lambda:['file:///run/single-vault/Files']
    ui.FolderWatcher.confirm_closed(watcher)
    watcher.on_closed.assert_not_called()


def test_unseen_folder_never_counts_as_closed(folder_watcher):
    ui,watcher=folder_watcher;watcher.seen=False;watcher.locations=lambda:[]
    ui.FolderWatcher.confirm_closed(watcher)
    watcher.on_closed.assert_not_called()


def test_untracked_folder_timeout_locks_safely(folder_watcher):
    ui,watcher=folder_watcher;watcher.seen=False
    ui.FolderWatcher.open_timeout(watcher)
    watcher.on_missing.assert_called_once()


def test_folder_close_revokes_session_and_keeps_locker_open(close_ui):
    ui,app=close_ui;app.session_unlocked=True;app.folder_retry_timer=0
    app.try_folder_lock=Mock(return_value=False)
    ui.VaultApp.folder_closed(app)
    assert not app.session_unlocked
    app.try_folder_lock.assert_called_once()
    app.win.destroy.assert_not_called()


def test_folder_lock_retries_when_busy(close_ui,monkeypatch):
    ui,app=close_ui;app.busy=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    assert ui.VaultApp.try_folder_lock(app)==ui.GLib.SOURCE_CONTINUE
    app.operation.assert_not_called()
    app.busy=False
    assert ui.VaultApp.try_folder_lock(app)==ui.GLib.SOURCE_CONTINUE
    app.operation.assert_called_once_with('lock')


def test_folder_lock_retry_stops_once_locked(close_ui,monkeypatch):
    ui,app=close_ui;app.folder_retry_timer=123
    monkeypatch.setattr(ui,'status',lambda:'locked')
    assert ui.VaultApp.try_folder_lock(app)==ui.GLib.SOURCE_REMOVE
    assert app.folder_retry_timer==0
    app.operation.assert_not_called()


def test_successful_auth_opens_tracked_folder_automatically(close_ui,monkeypatch):
    ui,app=close_ui;app.session_unlocked=False
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.finish(app,'Unlocked.','unlock',True)
    assert app.session_unlocked
    app.open_folder.assert_called_once_with()


def test_failed_auth_never_opens_folder(close_ui,monkeypatch):
    ui,app=close_ui;app.session_unlocked=False
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.finish(app,'Cancelled.','unlock',False)
    app.open_folder.assert_not_called()


def test_closing_during_successful_auth_locks_instead_of_opening(close_ui,monkeypatch):
    ui,app=close_ui;app.session_unlocked=False;app.close_pending=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.finish(app,'Unlocked.','unlock',True)
    app.open_folder.assert_not_called()
    app.operation.assert_called_once_with('lock')
