#!/usr/bin/python3
"""Vault: a small GTK front end; privilege/authentication lives in polkit."""
import argparse
import os
from pathlib import Path
import subprocess
import threading
import time

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango

APP_ID = 'local.singlevault.App'
FILES = Path('/run/single-vault/Files')
HELPER = Path('/usr/local/libexec')
ASSETS = Path(__file__).resolve().parent / 'assets'


def status():
    try:
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            fields = line.split()
            if len(fields) > 6 and fields[4] == str(FILES):
                tail = fields[fields.index('-')+1:]
                return 'unlocked' if tail[:2] == ['fuse.gocryptfs', 'single-vault'] else 'unexpected'
        return 'locked' if (HELPER / 'single-vault-unlock').exists() else 'setup'
    except OSError:
        return 'unknown'


class FolderWatcher:
    """Observe GNOME Files locations; only a previously observed vault can close."""
    def __init__(self, on_closed, on_missing):
        self.on_closed = on_closed
        self.on_missing = on_missing
        self.armed = False
        self.seen = False
        self.close_timer = 0
        self.open_timer = 0
        self.proxy = Gio.DBusProxy.new_for_bus_sync(
            Gio.BusType.SESSION, Gio.DBusProxyFlags.NONE, None,
            'org.freedesktop.FileManager1', '/org/freedesktop/FileManager1',
            'org.freedesktop.FileManager1', None)
        if self.proxy.get_cached_property('OpenLocations') is None:
            raise RuntimeError('GNOME Files does not provide open-folder tracking.')
        self.proxy.connect('g-properties-changed', lambda *_: self.update())
        self.proxy.connect('notify::g-name-owner', lambda *_: self.update())

    @staticmethod
    def includes_vault(locations):
        root = os.path.normpath(str(FILES))
        for uri in locations:
            path = Gio.File.new_for_uri(uri).get_path()
            if path and (os.path.normpath(path) == root or os.path.normpath(path).startswith(root + '/')):
                return True
        return False

    def locations(self):
        if self.proxy.get_name_owner() is None:
            return []
        value = self.proxy.get_cached_property('OpenLocations')
        return value.unpack() if value is not None else []

    def disarm(self):
        self.armed = False
        self.seen = False
        for name in ('close_timer', 'open_timer'):
            timer = getattr(self, name)
            if timer:
                GLib.source_remove(timer)
                setattr(self, name, 0)

    def arm(self):
        self.disarm()
        self.armed = True
        self.open_timer = GLib.timeout_add_seconds(15, self.open_timeout)
        self.update()

    def open_timeout(self):
        self.open_timer = 0
        if self.armed and not self.seen:
            self.disarm()
            self.on_missing()
        return GLib.SOURCE_REMOVE

    def update(self):
        if not self.armed:
            return
        if self.includes_vault(self.locations()):
            self.seen = True
            for name in ('open_timer', 'close_timer'):
                timer = getattr(self, name)
                if timer:
                    GLib.source_remove(timer)
                    setattr(self, name, 0)
        elif self.seen and not self.close_timer:
            # Brief location changes while navigating should not close a session.
            self.close_timer = GLib.timeout_add(600, self.confirm_closed)

    def confirm_closed(self):
        self.close_timer = 0
        if self.armed and self.seen and not self.includes_vault(self.locations()):
            self.disarm()
            self.on_closed()
        return GLib.SOURCE_REMOVE


def vault_windows(windows):
    """Only Files windows displaying the vault or one of its subfolders."""
    return {path: locations for path, locations in windows.items()
            if path.startswith('/org/gnome/Nautilus/window/')
            and path.rsplit('/', 1)[-1].isdigit()
            and FolderWatcher.includes_vault(locations)}


class VaultFolderCloser:
    """Close only Files windows selected by their reported locations."""
    def __init__(self):
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        self.owner = self.bus.call_sync(
            'org.freedesktop.DBus', '/org/freedesktop/DBus',
            'org.freedesktop.DBus', 'GetNameOwner',
            GLib.Variant('(s)', ('org.freedesktop.FileManager1',)), None,
            Gio.DBusCallFlags.NONE, 1500, None).unpack()[0]

    def property(self, path, interface, name):
        return self.bus.call_sync(
            self.owner, path, 'org.freedesktop.DBus.Properties', 'Get',
            GLib.Variant('(ss)', (interface, name)), None,
            Gio.DBusCallFlags.NONE, 1500, None).unpack()[0]

    def windows(self):
        try:
            return self.property('/org/freedesktop/FileManager1',
                                 'org.freedesktop.FileManager1', 'OpenWindowsWithLocations')
        except GLib.Error as exc:
            if Gio.DBusError.get_remote_error(exc) in (
                    'org.freedesktop.DBus.Error.NameHasNoOwner',
                    'org.freedesktop.DBus.Error.ServiceUnknown'):
                return {}
            raise

    def close(self):
        if self.property('/org/gnome/Nautilus', 'org.gtk.Application', 'Busy'):
            raise RuntimeError('Files is busy copying or moving files. Wait for it to finish, then try again.')
        targets = set(vault_windows(self.windows()))
        deadline = time.monotonic() + 12
        # The window action closes one tab at a time. Re-read before each call
        # and stop as soon as no vault location remains in that window.
        for _ in range(256):
            remaining = targets.intersection(vault_windows(self.windows()))
            if not remaining:
                return
            if time.monotonic() > deadline:
                break
            if self.property('/org/gnome/Nautilus', 'org.gtk.Application', 'Busy'):
                raise RuntimeError('Files started a file operation. Wait for it to finish, then try again.')
            path = sorted(remaining)[0]
            self.bus.call_sync(
                self.owner, path, 'org.gtk.Actions', 'Activate',
                GLib.Variant('(sava{sv})', ('close-current-view', [], {})),
                None, Gio.DBusCallFlags.NONE, 1500, None)
            time.sleep(0.06)
        raise RuntimeError('Some vault folders are still open in Files. Close them and try Lock vault again.')


class VaultApp(Adw.Application):
    def __init__(self, demo=False):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.demo = demo
        self.busy = False
        self.close_pending = False
        self.session_unlocked = False
        self.startup_auth_pending = False
        self.last_state = None
        self.compact = False
        self.folder_watch = None
        self.folder_retry_timer = 0
        self.manual_lock_pending = False
        self.close_folder_offered = False
        self.connect('activate', self.activate)
        shortcuts = [
            ('unlock-vault', '<Primary>u', lambda: self.operation('unlock')),
            ('lock-vault', '<Primary>l', self.request_lock),
            ('open-vault', '<Primary>o', self.open_folder),
            ('close-vault-folders', '<Primary><Shift>l', self.close_folder_and_lock),
        ]
        for name, accelerator, callback in shortcuts:
            action = Gio.SimpleAction.new(name, None)
            action.set_enabled(False)
            action.connect('activate', lambda _a, _p, callback=callback: callback())
            self.add_action(action)
            self.set_accels_for_action('app.' + name, [accelerator])

    def activate(self, *_):
        if self.get_active_window():
            self.get_active_window().present()
            return
        win = Adw.ApplicationWindow(application=self, title='Vault', default_width=520, default_height=700)
        self.win = win
        win.set_size_request(260, 240)
        win.add_css_class('vault-window')
        win.connect('close-request', self.request_close)
        Gtk.Window.set_default_icon_name(APP_ID)
        css = Gtk.CssProvider()
        css.load_from_path(str(ASSETS / 'style.css'))
        Gtk.StyleContext.add_provider_for_display(win.get_display(), css, Gtk.STYLE_PROVIDER_PRIORITY_USER + 1)
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_LIGHT)
        settings = Gtk.Settings.get_default()
        self.sync_motion(settings)
        settings.connect('notify::gtk-enable-animations', self.sync_motion)
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        header = Adw.HeaderBar()
        header.add_css_class('flat')
        brand = Gtk.Label(label='VAULT')
        brand.add_css_class('brand')
        header.set_title_widget(brand)
        outer.append(header)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        clamp = Adw.Clamp(maximum_size=392, tightening_threshold=320)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0,
                      margin_start=28, margin_end=28, margin_top=16, margin_bottom=24)
        self.state_label = Gtk.Label(halign=Gtk.Align.CENTER, margin_bottom=22)
        self.state_label.set_justify(Gtk.Justification.CENTER)
        self.state_label.add_css_class('state-pill')
        box.append(self.state_label)
        self.icon = Gtk.Image.new_from_file(str(ASSETS / 'vault.svg'))
        self.icon.add_css_class('hero-icon')
        self.icon.set_pixel_size(104)
        self.icon.set_margin_bottom(22)
        box.append(self.icon)
        self.heading = Gtk.Label(label='A little space.\nJust for you.', justify=Gtk.Justification.CENTER)
        self.heading.add_css_class('hero-title')
        self.heading.set_margin_bottom(12)
        box.append(self.heading)
        self.description = Gtk.Label(wrap=True, justify=Gtk.Justification.CENTER, max_width_chars=38)
        self.description.add_css_class('hero-description')
        self.description.set_margin_bottom(24)
        box.append(self.description)
        chips = Gtk.Box(spacing=8, halign=Gtk.Align.CENTER, margin_bottom=26)
        for name, icon in [('Documents', 'text-x-generic-symbolic'), ('Photos', 'image-x-generic-symbolic'), ('Videos', 'video-x-generic-symbolic')]:
            chip = Gtk.Box(spacing=6)
            chip.add_css_class('file-chip')
            chip.append(Gtk.Image.new_from_icon_name(icon))
            chip.append(Gtk.Label(label=name))
            chips.append(chip)
        box.append(chips)
        self.file_chips = chips
        self.content_box = box
        def action(label, icon, callback, primary=False):
            button = Gtk.Button()
            button.add_css_class('vault-primary' if primary else 'vault-secondary')
            content = Gtk.Box(spacing=9, halign=Gtk.Align.CENTER)
            content.append(Gtk.Image.new_from_icon_name(icon))
            text = Gtk.Label(label=label, wrap=True, justify=Gtk.Justification.CENTER)
            text.set_ellipsize(Pango.EllipsizeMode.END)
            content.append(text)
            button.set_child(content)
            button.set_cursor_from_name('pointer')
            button.connect('clicked', lambda clicked: self.click_feedback(clicked, callback))
            return button
        self.unlock_button = action('Unlock vault', 'changes-prevent-symbolic', lambda *_: self.operation('unlock'), True)
        self.unlock_button.set_tooltip_text('Unlock vault · Ctrl+U')
        box.append(self.unlock_button)
        self.open_button = action('Open my files', 'folder-open-symbolic', self.open_folder, True)
        self.open_button.set_tooltip_text('Open my files · Ctrl+O')
        box.append(self.open_button)
        self.lock_button = action('Lock vault', 'changes-prevent-symbolic', self.request_lock)
        self.lock_button.set_margin_top(10)
        self.lock_button.set_tooltip_text('Lock vault · Ctrl+L')
        box.append(self.lock_button)
        self.close_folder_button = action('Close vault windows & lock', 'window-close-symbolic', self.close_folder_and_lock)
        self.close_folder_button.set_margin_top(10)
        self.close_folder_button.set_visible(False)
        self.close_folder_button.set_tooltip_text('Closes Files windows showing the vault, including other tabs in those windows, then retries locking. Other Files windows stay open. Ctrl+Shift+L')
        box.append(self.close_folder_button)
        self.close_folder_note = Gtk.Label(
            label='Closes Files windows showing this vault, including their other tabs.',
            wrap=True, justify=Gtk.Justification.CENTER, margin_top=8, visible=False)
        self.close_folder_note.add_css_class('operation-message')
        box.append(self.close_folder_note)
        auth = Gtk.Box(spacing=12, margin_top=18)
        auth.add_css_class('auth-card')
        self.auth_card = auth
        auth_icon = Gtk.Image.new_from_icon_name('auth-fingerprint-symbolic')
        auth_icon.set_pixel_size(26)
        auth_icon.add_css_class('auth-icon')
        self.auth_icon = auth_icon
        auth.append(auth_icon)
        self.auth_spinner = Gtk.Spinner(visible=False, width_request=26, height_request=26)
        self.auth_spinner.add_css_class('auth-icon')
        auth.append(self.auth_spinner)
        auth_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        line = Gtk.Label(label='A touch, and you’re in.', xalign=0)
        self.auth_title = line
        line.set_wrap(True)
        line.add_css_class('auth-title')
        auth_text.append(line)
        line = Gtk.Label(label='Fingerprint first. Login password works too.', xalign=0, wrap=True)
        self.auth_caption = line
        line.add_css_class('auth-caption')
        auth_text.append(line)
        auth.append(auth_text)
        box.append(auth)
        self.message = Gtk.Label(wrap=True, selectable=True, justify=Gtk.Justification.CENTER, margin_top=12)
        self.message.connect('notify::label', lambda *_: self.message.set_visible(bool(self.message.get_label())))
        self.message.set_visible(False)
        self.message.add_css_class('operation-message')
        box.append(self.message)
        footer = Gtk.Box(spacing=7, halign=Gtk.Align.CENTER, margin_top=14)
        footer.add_css_class('vault-footer')
        footer.append(Gtk.Image.new_from_icon_name('changes-prevent-symbolic'))
        label = Gtk.Label(label='Close the vault folder or this window to lock.')
        label.set_wrap(True)
        label.set_justify(Gtk.Justification.CENTER)
        label.add_css_class('footer-note')
        footer.append(label)
        box.append(footer)
        self.footer = footer
        clamp.set_child(box)
        scroll.set_child(clamp)
        outer.append(scroll)
        win.set_content(outer)
        # Native breakpoints follow the allocated window size in both directions.
        compact = Adw.Breakpoint.new(Adw.BreakpointCondition.parse(
            'max-width: 400sp or max-height: 620sp'))
        compact.connect('apply', lambda *_: self.set_compact(True))
        compact.connect('unapply', lambda *_: self.set_compact(False))
        win.add_breakpoint(compact)
        self.refresh()
        GLib.timeout_add_seconds(2, self.refresh)
        win.present()
        self.start_session()

    def set_compact(self, compact):
        self.compact = compact
        self.update_layout()

    def update_layout(self):
        if self.compact:
            self.win.add_css_class('compact')
        else:
            self.win.remove_css_class('compact')
        for widget in (self.icon, self.heading, self.file_chips, self.footer):
            widget.set_visible(not self.compact)
        # Setup instructions and recovery guidance remain available at any size.
        self.description.set_visible(not self.compact or self.last_state not in ('locked', 'unlocked'))
        self.auth_card.set_visible(not self.compact or self.busy or self.last_state == 'locked')
        self.auth_caption.set_visible(not self.compact)
        self.auth_title.set_label('Fingerprint or password' if self.compact else 'A touch, and you’re in.')
        self.content_box.set_margin_start(16 if self.compact else 28)
        self.content_box.set_margin_end(16 if self.compact else 28)
        self.content_box.set_margin_top(8 if self.compact else 16)
        self.content_box.set_margin_bottom(12 if self.compact else 24)
        self.state_label.set_margin_bottom(16 if self.compact else 22)
        self.auth_card.set_margin_top(12 if self.compact else 18)

    def sync_motion(self, settings, *_):
        if settings.get_property('gtk-enable-animations'):
            self.win.remove_css_class('reduced-motion')
        else:
            self.win.add_css_class('reduced-motion')

    def click_feedback(self, button, callback):
        button.add_css_class('click-feedback')
        def clear():
            button.remove_css_class('click-feedback')
            return GLib.SOURCE_REMOVE
        GLib.timeout_add(180, clear)
        callback(button)

    def start_session(self):
        # Never inherit access from a mount left open by an earlier app instance.
        self.session_unlocked = False
        self.startup_auth_pending = False
        if self.demo:
            return
        state = status()
        if state == 'unlocked':
            self.startup_auth_pending = True
            self.operation('lock')
        elif state == 'locked':
            self.operation('unlock')

    def refresh(self):
        state = 'locked' if self.demo else status()
        if state == 'unlocked' and not self.session_unlocked:
            state = 'reset'
        if state != self.last_state:
            self.message.set_label('')
        self.last_state = state
        if state == 'locked' and self.folder_watch is not None:
            self.folder_watch.disarm()
        labels = {
            'locked': ('●  LOCKED', 'Your documents, photos and videos, in one private place. Unlock to make yourself at home.'),
            'unlocked': ('●  UNLOCKED', 'Everything inside is yours to organize. Add, edit or remove files, then lock up when you’re done.'),
            'reset': ('SESSION OPEN', 'Close any files or folders using the vault, then click Lock vault. Authenticate again to start a new session.'),
            'setup': ('One-time setup needed', 'Run the administrator setup command in the README. Your vault has not been created yet.'),
            'unexpected': ('Unexpected mount', 'Another filesystem occupies this location. Ask an administrator to check it.'),
            'unknown': ('Status unavailable', 'The app cannot read the current mount status.'),
        }
        label, text = labels[state]
        self.state_label.set_label(label)
        self.state_label.set_tooltip_text(label)
        self.description.set_label(text)
        self.heading.set_label('Welcome back.\nYour vault is open.' if state == 'unlocked' else 'A little space.\nJust for you.')
        if state == 'unlocked':
            self.state_label.add_css_class('is-open')
        else:
            self.state_label.remove_css_class('is-open')
        self.unlock_button.set_visible(state != 'unlocked')
        self.unlock_button.set_sensitive(state == 'locked' and not self.busy)
        self.open_button.set_visible(state == 'unlocked')
        self.open_button.set_sensitive(not self.busy)
        self.lock_button.set_visible(state in ('unlocked', 'reset'))
        self.lock_button.set_sensitive(not self.busy)
        if state == 'locked':
            self.close_folder_offered = False
        offer_close = self.close_folder_offered and state in ('unlocked', 'reset')
        self.close_folder_button.set_visible(offer_close)
        self.close_folder_note.set_visible(offer_close)
        self.close_folder_button.set_sensitive(not self.busy)
        for name, enabled in (
            ('unlock-vault', state == 'locked'),
            ('lock-vault', state in ('unlocked', 'reset')),
            ('open-vault', state == 'unlocked'),
            ('close-vault-folders', offer_close),
        ):
            self.lookup_action(name).set_enabled(enabled and not self.busy and not self.demo)
        self.auth_icon.set_visible(not self.busy)
        self.auth_spinner.set_visible(self.busy)
        if self.busy:
            self.auth_card.add_css_class('is-busy')
            self.auth_spinner.start()
        else:
            self.auth_card.remove_css_class('is-busy')
            self.auth_spinner.stop()
        self.update_layout()
        return GLib.SOURCE_CONTINUE

    def request_lock(self, *_):
        if self.busy or self.demo:
            return
        self.manual_lock_pending = True
        self.close_folder_offered = False
        self.operation('lock')

    def close_folder_and_lock(self, *_):
        if self.busy or self.demo or not self.close_folder_offered:
            return
        self.busy = True
        self.refresh()
        self.message.set_label('Closing Files windows showing the vault…')
        def worker():
            error = None
            try:
                VaultFolderCloser().close()
            except (GLib.Error, RuntimeError) as exc:
                error = str(exc)
            GLib.idle_add(self.finish_folder_close, error)
        threading.Thread(target=worker, daemon=True).start()

    def finish_folder_close(self, error):
        self.busy = False
        if error:
            # A failed recovery cancels a pending window-close request too.
            # Otherwise a later unrelated unlock could unexpectedly close it.
            if self.close_pending and status() == 'locked':
                self.close_pending = False
                self.win.destroy()
                return GLib.SOURCE_REMOVE
            self.close_pending = False
            self.refresh()
            self.message.set_label('Could not close the vault folder: ' + error)
        else:
            self.manual_lock_pending = True
            self.close_folder_offered = False
            self.operation('lock')
        return GLib.SOURCE_REMOVE

    def operation(self, action):
        if self.busy or self.demo:
            return
        self.busy = True
        self.refresh()
        self.message.set_label('Waiting for system authentication…' if action == 'unlock' else 'Locking…')
        def worker():
            succeeded = False
            try:
                result = subprocess.run(['/usr/bin/pkexec', str(HELPER / f'single-vault-{action}')],
                                        capture_output=True, text=True, timeout=180)
                succeeded = result.returncode == 0
                if result.returncode in (126, 127):
                    message = 'Authentication cancelled or denied. No access was granted.'
                else:
                    message = result.stdout.strip() or ('Operation completed.' if result.returncode == 0 else 'Operation failed. Check the system authentication prompt.')
            except (OSError, subprocess.TimeoutExpired) as exc:
                message = f'Could not complete operation: {exc}'
            GLib.idle_add(self.finish, message, action, succeeded)
        threading.Thread(target=worker, daemon=True).start()

    def request_close(self, *_):
        if self.demo:
            return False
        if self.busy:
            self.close_pending = True
            self.message.set_label('Finish or cancel the current operation. The vault will lock before this window closes.')
            return True
        state = status()
        if state in ('locked', 'setup'):
            return False
        if state == 'unlocked':
            self.close_pending = True
            self.operation('lock')
            return True
        self.message.set_label('Cannot verify that the vault is locked. This window will stay open; check its status before closing.')
        return True

    def finish(self, message, action, succeeded=False):
        if action == 'lock' and getattr(self, 'manual_lock_pending', False):
            self.manual_lock_pending = False
            self.close_folder_offered = False
            if not succeeded and status() == 'unlocked':
                try:
                    self.close_folder_offered = bool(vault_windows(VaultFolderCloser().windows()))
                except (GLib.Error, RuntimeError):
                    pass
        if action == 'unlock' and succeeded and status() == 'unlocked':
            self.session_unlocked = True
        elif action == 'lock':
            self.session_unlocked = False
        self.busy = False
        self.refresh()
        self.message.set_label(message)
        if self.close_pending:
            self.startup_auth_pending = False
            state = status()
            if state == 'locked':
                self.close_pending = False
                self.win.destroy()
            elif state == 'unlocked' and action == 'unlock':
                # Closing during authentication must not leave a newly opened vault behind.
                self.operation('lock')
            else:
                self.close_pending = False
                self.message.set_label(message + '\nThe window stayed open because locking could not be confirmed. Close files using the vault, then try again.')
        elif self.startup_auth_pending and action == 'lock' and succeeded and status() == 'locked':
            self.startup_auth_pending = False
            self.operation('unlock')
        elif action == 'unlock' and succeeded and self.session_unlocked:
            self.open_folder()
        return GLib.SOURCE_REMOVE

    def folder_closed(self):
        self.close_folder_offered = False
        self.session_unlocked = False
        if self.folder_retry_timer:
            return
        if self.try_folder_lock():
            self.folder_retry_timer = GLib.timeout_add_seconds(3, self.try_folder_lock)

    def try_folder_lock(self):
        if status() == 'locked':
            self.folder_retry_timer = 0
            return GLib.SOURCE_REMOVE
        if not self.busy and status() == 'unlocked':
            self.operation('lock')
        return GLib.SOURCE_CONTINUE

    def folder_missing(self):
        self.folder_closed()
        self.message.set_label('The folder could not be tracked, so the vault is being locked. Try Open my files again after unlocking.')

    def open_folder(self, *_):
        if not self.demo and self.session_unlocked and status() == 'unlocked':
            try:
                if self.folder_watch is None:
                    self.folder_watch = FolderWatcher(self.folder_closed, self.folder_missing)
                self.folder_watch.arm()
                Gio.AppInfo.launch_default_for_uri(FILES.as_uri(), None)
            except (GLib.Error, RuntimeError) as exc:
                if self.folder_watch is not None:
                    self.folder_watch.disarm()
                self.folder_closed()
                self.message.set_label(f'Could not open a tracked vault folder: {exc}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--demo', action='store_true', help='Preview the interface with all vault operations disabled.')
    args = parser.parse_args()
    raise SystemExit(VaultApp(args.demo).run([]))
