"""Recovery action gating, scoped Files closure and normal-lock retry."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import pytest

@pytest.fixture
def ui():
    spec=importlib.util.spec_from_file_location('vault_close_folder',Path(__file__).resolve().parents[1]/'app.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def app_state():
    return SimpleNamespace(demo=False,busy=False,close_folder_offered=False,
        manual_lock_pending=False,session_unlocked=True,close_pending=False,
        startup_auth_pending=False,message=Mock(),operation=Mock(),refresh=Mock(),open_folder=Mock())


def test_close_offer_only_after_manual_failed_lock_with_vault_open(ui,monkeypatch):
    app=app_state();app.manual_lock_pending=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    monkeypatch.setattr(ui,'VaultFolderCloser',lambda:SimpleNamespace(windows=lambda:{'/org/gnome/Nautilus/window/1':['file:///run/single-vault/Files/Subfolder']}))
    ui.VaultApp.finish(app,'Busy','lock',False)
    assert app.close_folder_offered
    assert not app.manual_lock_pending
    assert not app.session_unlocked


@pytest.mark.parametrize('manual,success,state,windows',[
    (False,False,'unlocked',{'/org/gnome/Nautilus/window/1':['file:///run/single-vault/Files']}),
    (True,True,'locked',{}),
    (True,False,'unlocked',{'/org/gnome/Nautilus/window/1':['file:///home/voidnode']}),
])
def test_offer_hidden_for_auto_lock_success_or_no_open_vault(ui,monkeypatch,manual,success,state,windows):
    app=app_state();app.manual_lock_pending=manual
    monkeypatch.setattr(ui,'status',lambda:state)
    monkeypatch.setattr(ui,'VaultFolderCloser',lambda:SimpleNamespace(windows=lambda:windows))
    ui.VaultApp.finish(app,'Result','lock',success)
    assert not app.close_folder_offered


def test_direct_lock_marks_intent_without_closing_files(ui):
    app=app_state();ui.VaultApp.request_lock(app)
    assert app.manual_lock_pending
    app.operation.assert_called_once_with('lock')


def test_closed_files_retry_normal_lock(ui):
    app=app_state();app.busy=True;app.close_folder_offered=True
    ui.VaultApp.finish_folder_close(app,None)
    assert not app.busy and not app.close_folder_offered
    app.operation.assert_called_once_with('lock')


def test_close_failure_never_attempts_unlock_or_forced_lock(ui):
    app=app_state();app.busy=True;app.close_folder_offered=True
    ui.VaultApp.finish_folder_close(app,'Files is busy')
    app.operation.assert_not_called()
    assert app.close_folder_offered and not app.busy


def test_window_filter_does_not_match_neighbor_paths_or_other_apps(ui):
    data={'/org/gnome/Nautilus/window/1':['file:///home/voidnode'],
          '/org/gnome/Nautilus/window/2':['file:///run/single-vault/Files'],
          '/org/gnome/Nautilus/window/3':['file:///run/single-vault/Files/Subfolder'],
          '/org/gnome/Nautilus/window/4':['file:///run/single-vault/Files-other'],
          '/other/window/5':['file:///run/single-vault/Files']}
    assert set(ui.vault_windows(data))=={'/org/gnome/Nautilus/window/2','/org/gnome/Nautilus/window/3'}


def test_scoped_closure_leaves_unrelated_window_open(ui,monkeypatch):
    closer=object.__new__(ui.VaultFolderCloser);closer.owner=':1.100'
    data={'/org/gnome/Nautilus/window/1':['file:///home/voidnode'],
          '/org/gnome/Nautilus/window/2':['file:///run/single-vault/Files/Subfolder','file:///run/single-vault/Files']}
    closer.property=Mock(return_value=False);closer.windows=lambda:dict(data)
    def close(owner,path,*args):
        data[path].pop()
        if not data[path]:del data[path]
    closer.bus=SimpleNamespace(call_sync=Mock(side_effect=close))
    monkeypatch.setattr(ui.time,'sleep',lambda _:None)
    closer.close()
    assert data=={'/org/gnome/Nautilus/window/1':['file:///home/voidnode']}
    assert closer.bus.call_sync.call_count==2


def test_files_transfer_prevents_window_closure(ui):
    closer=object.__new__(ui.VaultFolderCloser)
    closer.property=Mock(return_value=True);closer.bus=Mock()
    with pytest.raises(RuntimeError,match='busy'):
        closer.close()
    closer.bus.call_sync.assert_not_called()


def test_failed_folder_recovery_cancels_pending_window_close(ui,monkeypatch):
    app=app_state();app.busy=True;app.close_pending=True;app.close_folder_offered=True
    monkeypatch.setattr(ui,'status',lambda:'unlocked')
    ui.VaultApp.finish_folder_close(app,'Could not close Files')
    assert not app.close_pending
    assert app.close_folder_offered
    app.operation.assert_not_called()


def test_failed_folder_recovery_can_finish_close_if_already_locked(ui,monkeypatch):
    app=app_state();app.busy=True;app.close_pending=True;app.win=Mock()
    monkeypatch.setattr(ui,'status',lambda:'locked')
    ui.VaultApp.finish_folder_close(app,'Files closed')
    app.win.destroy.assert_called_once()
    assert not app.close_pending
    app.operation.assert_not_called()
