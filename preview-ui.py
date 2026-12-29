"""Render a non-interactive GTK demo through Broadway; never opens the real vault."""
import os
from pathlib import Path
import subprocess
import time
from playwright.sync_api import sync_playwright
base=Path(__file__).resolve().parent
with (base/'preview.log').open('w') as log:
    daemon=subprocess.Popen(['/usr/bin/gtk4-broadwayd','--address=127.0.0.1','--port=8099',':19'],stdout=log,stderr=log)
    app=None
    try:
        time.sleep(.5)
        assert daemon.poll() is None, 'Broadway did not start'
        env=dict(os.environ,GDK_BACKEND='broadway',BROADWAY_DISPLAY=':19',DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent-single-vault-preview-bus')
        app=subprocess.Popen(['/usr/bin/python3','-I',str(base/'app.py'),'--demo'],env=env,stdout=log,stderr=log)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(headless=True, executable_path='/usr/bin/chromium')
            page=browser.new_page(viewport={'width':800,'height':800},device_scale_factor=1)
            page.goto('http://127.0.0.1:8099');page.wait_for_timeout(1800)
            assert app.poll() is None, 'GTK app exited early'
            page.screenshot(path=str(base/'preview.png'))
            page.mouse.move(300, 548)
            page.wait_for_timeout(240)
            page.screenshot(path=str(base/'preview-hover.png'))
            page.mouse.down()
            page.wait_for_timeout(80)
            page.screenshot(path=str(base/'preview-press.png'))
            page.mouse.up()
            page.wait_for_timeout(280)
            assert app.poll() is None, 'GTK app exited during interaction preview'
            assert (base/'preview.png').read_bytes() != (base/'preview-hover.png').read_bytes(), 'Hover state did not change'
            assert (base/'preview-hover.png').read_bytes() != (base/'preview-press.png').read_bytes(), 'Press state did not change'
            browser.close()
    finally:
        if app and app.poll() is None:
            app.terminate();app.wait(timeout=5)
        if daemon.poll() is None:
            daemon.terminate();daemon.wait(timeout=5)
print((base/'preview.log').read_text())
