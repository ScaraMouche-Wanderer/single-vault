"""Root-owned logind watcher: request safe locking on screen lock, logout or suspend."""
import sys
import gi
gi.require_version('Gio', '2.0')
from gi.repository import Gio, GLib
import backend

pending = False
sessions = {}
bus = None


def refresh_sessions():
    global sessions
    rows = bus.call_sync('org.freedesktop.login1', '/org/freedesktop/login1',
                         'org.freedesktop.login1.Manager', 'ListSessions', None,
                         GLib.VariantType.new('(a(susso))'), Gio.DBusCallFlags.NONE, 5000, None).unpack()[0]
    sessions = {row[4]: row[1] for row in rows}


def retry():
    global pending
    if pending:
        try:
            backend.lock()
            pending = False
            print('Vault locked.', flush=True)
        except Exception as exc:
            print(f'Lock pending: {exc}', flush=True)
    return GLib.SOURCE_CONTINUE


def request_lock():
    global pending
    pending = True
    retry()


def signal(_bus, _sender, path, iface, signal_name, parameters):
    try:
        uid = backend.owner()['uid']
        values = parameters.unpack()
        if iface == 'org.freedesktop.login1.Manager':
            if signal_name == 'PrepareForSleep' and values[0]:
                request_lock()
            elif signal_name == 'SessionRemoved':
                if sessions.get(values[1]) == uid:
                    request_lock()
                refresh_sessions()
            elif signal_name == 'SessionNew':
                refresh_sessions()
        elif sessions.get(path) == uid:
            if signal_name == 'Lock':
                request_lock()
            elif signal_name == 'PropertiesChanged' and values[0] == 'org.freedesktop.login1.Session':
                if values[1].get('LockedHint', False):
                    request_lock()
    except Exception as exc:
        print(f'Vault monitor: {exc}', file=sys.stderr, flush=True)


def main():
    global bus
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    refresh_sessions()
    bus.signal_subscribe('org.freedesktop.login1', None, None, None, None,
                         Gio.DBusSignalFlags.NONE, signal)
    GLib.timeout_add_seconds(5, retry)
    GLib.MainLoop().run()


if __name__ == '__main__':
    main()
