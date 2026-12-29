"""Live GNOME Files test using an empty disposable folder, never the real vault."""
from pathlib import Path
import subprocess
import tempfile
import time
import app
from gi.repository import Gio, GLib


def wait_for(predicate, seconds=12):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        while GLib.MainContext.default().pending():
            GLib.MainContext.default().iteration(False)
        if predicate():
            return
        time.sleep(.04)
    raise AssertionError('Timed out waiting for GNOME Files location tracking')


with tempfile.TemporaryDirectory(prefix='single-vault-folder-check-') as temp:
    app.FILES=Path(temp)
    closed=[];missing=[]
    watcher=app.FolderWatcher(lambda:closed.append(True),lambda:missing.append(True))
    watcher.arm()
    uri=app.FILES.as_uri()
    # Nautilus can remain in the foreground if it is the first Files process.
    subprocess.Popen(['/usr/bin/nautilus','--new-window',uri],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    bus=Gio.bus_get_sync(Gio.BusType.SESSION,None)
    own=[]
    try:
        wait_for(lambda:watcher.seen)
        print('PASS: real GNOME Files opening the disposable folder was detected',flush=True)
        windows=watcher.proxy.get_cached_property('OpenWindowsWithLocations').unpack()
        own=[path for path,locations in windows.items() if uri in locations]
        assert own, 'The disposable test window could not be identified'
        for path in own:
            actions=bus.call_sync('org.gnome.Nautilus',path,'org.gtk.Actions','List',None,None,Gio.DBusCallFlags.NONE,3000,None).unpack()[0]
            assert 'close-current-view' in actions, 'The test window has no close-tab action'
            bus.call_sync('org.gnome.Nautilus',path,'org.gtk.Actions','Activate',GLib.Variant('(sava{sv})',('close-current-view',[],{})),None,Gio.DBusCallFlags.NONE,3000,None)
        wait_for(lambda:bool(closed))
        assert not missing
        print('PASS: closing only that test window triggered the folder-closed callback',flush=True)
    finally:
        watcher.disarm()
