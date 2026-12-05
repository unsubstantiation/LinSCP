#!/usr/bin/env python3
"""Native Linux vault lifecycle smoke using AT-SPI and real keyboard input.

Run under dbus-run-session and xvfb-run with WebKitGTK, pyatspi and openbox.
The binary is copied into a disposable writable portable application directory.
"""
import os, subprocess, time, sys, tempfile, shutil
from pathlib import Path
import pyatspi
from native_chooser import select_existing_file, enter_verified_path, focused_location_entry, location_diagnostics, wait_for_location
root = Path(tempfile.mkdtemp(prefix='sshboss-atspi-', dir=os.environ.get('RUNNER_TEMP'))).resolve()
home = root / 'home'; home.mkdir(exist_ok=True)
appdir = root / 'app'; appdir.mkdir(exist_ok=True)
config = root / 'config'; config.mkdir(exist_ok=True)
subprocess.run(['cp', str(Path(sys.argv[1]).resolve()), str(appdir / 'sshboss-gui')], check=True)
env = dict(os.environ, SSHBOSS_CONFIG_DIR=str(config), WEBKIT_DISABLE_COMPOSITING_MODE='1', WEBKIT_DISABLE_DMABUF_RENDERER='1', LIBGL_ALWAYS_SOFTWARE='1', NO_AT_BRIDGE='0', HOME=str(home))
wm=subprocess.Popen(['openbox'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
log=open(root / 'gui.log', 'w+')
app=subprocess.Popen([str(appdir / 'sshboss-gui')], env=env, cwd=str(home), stdout=log, stderr=log)
second = None
try:
    for _ in range(90):
        p=subprocess.run(['xdotool','search','--onlyvisible','--pid',str(app.pid),'--name','^SSHBoss'],capture_output=True,text=True)
        if p.returncode == 0: break
        if app.poll() is not None:
            log.flush(); log.seek(0)
            raise RuntimeError('application exited: ' + log.read()[-2000:])
        time.sleep(1)
    else:
        log.flush(); log.seek(0)
        raise RuntimeError('window not found: ' + log.read()[-2000:])
    win=p.stdout.splitlines()[0]; subprocess.run(['xdotool','windowactivate','--sync',win],check=True); time.sleep(8)
    subprocess.run(['xdotool','type','correct vault password'],check=True); subprocess.run(['xdotool','key','Tab'],check=True); subprocess.run(['xdotool','type','correct vault password'],check=True); subprocess.run(['xdotool','key','Return'],check=True); time.sleep(10)
    desktop = pyatspi.Registry.getDesktop(0)
    def nodes(obj, depth=0):
        if depth > 24: return
        try:
            if obj.getState().contains(pyatspi.STATE_SHOWING): yield obj
            for child in obj: yield from nodes(child, depth+1)
        except Exception: return
    def find(name, role=None):
        return next((o for o in nodes(desktop) if o.name == name and (role is None or o.getRoleName() == role)), None)
    def act(obj):
        action=obj.queryAction()
        if not action.doAction(0): raise RuntimeError('action failed: '+obj.name)
    def dump(label):
        values=[]
        for obj in nodes(desktop):
            try:
                name=obj.name or ''; role=obj.getRoleName()
                if name and role in ['push button','entry','text','password text','check box','combo box','menu item','label','dialog','file chooser']: values.append(role+':'+name)
            except Exception: pass
        print('::notice title='+label+'::'+ ' | '.join(values)[-10000:], flush=True)
    def wait_for(predicate, label, seconds=45):
        for _ in range(seconds * 5):
            value=predicate()
            if value: return value
            time.sleep(.2)
        dump('Timed out '+label)
        raise RuntimeError('timeout: '+label)
    def lookup(name): return wait_for(lambda: find(name),name)
    def click(name, role=None): act(wait_for(lambda: find(name, role), name))
    def settext(name, value):
        obj=wait_for(lambda: find(name, 'entry') or find(name, 'password text'), name + ' input')
        if not obj.queryComponent().grabFocus(): raise RuntimeError('cannot focus '+name)
        subprocess.run(['xdotool', 'key', 'ctrl+a'], check=True)
        subprocess.run(['xdotool', 'type', '--clearmodifiers', value], check=True)
    # A second process with a different config root bypasses single-instance
    # activation but still must not acquire the same executable-relative vault.
    second_config = root / 'second-config'; second_config.mkdir()
    second_env = dict(env, SSHBOSS_CONFIG_DIR=str(second_config))
    stable = (appdir / 'sshboss.dat').read_bytes()
    second = subprocess.Popen([str(appdir / 'sshboss-gui')], env=second_env, cwd=str(home), stdout=log, stderr=log)
    for _ in range(90):
        p2=subprocess.run(['xdotool','search','--onlyvisible','--pid',str(second.pid),'--name','^SSHBoss'],capture_output=True,text=True)
        if p2.returncode == 0: break
        if second.poll() is not None: raise RuntimeError('second process exited unexpectedly')
        time.sleep(1)
    else: raise RuntimeError('second process window not found')
    subprocess.run(['xdotool','windowactivate','--sync',p2.stdout.splitlines()[0]],check=True); time.sleep(8)
    subprocess.run(['xdotool','type','correct vault password'],check=True)
    subprocess.run(['xdotool','key','Return'],check=True)
    def lock_error():
        for obj in nodes(desktop):
            try:
                if 'Cannot acquire container lock' in (obj.name or ''): return True
                if 'Cannot acquire container lock' in obj.queryText().getText(0,-1): return True
            except Exception: pass
        return False
    wait_for(lock_error, 'second instance vault lock refusal', 90)
    if (appdir / 'sshboss.dat').read_bytes() != stable: raise RuntimeError('second process changed locked vault')
    second.terminate(); second.wait(timeout=20); second = None
    subprocess.run(['xdotool','windowactivate','--sync',win],check=True)
    print('::notice title=Concurrent native vault::Different configuration roots cannot unlock the same active vault', flush=True)

    click('Site Manager'); time.sleep(2)
    settext('Site name:', 'smoke-site')
    settext('Host name:', 'smoke.example.test')
    settext('User Password:', 'site-secret-smoke')
    before=(appdir / 'sshboss.dat').read_bytes()
    click('Save')
    wait_for(lambda: (appdir / 'sshboss.dat').read_bytes() != before, 'saved site')
    subprocess.run(['xdotool','key','Escape'],check=True); time.sleep(1)
    click('Options'); click('Full application backup…'); time.sleep(1)
    settext('Backup password:', 'independent backup password')
    settext('Confirm password (export):', 'independent backup password')
    click('Export encrypted backup')
    backup=wait_for(lambda: next(home.glob('*.sshbossbak'), None), 'backup export', 90)
    data=backup.read_bytes()
    if not data.startswith(b'SSHBOSSBKC1') or b'site-secret-smoke' in data: raise RuntimeError('invalid or plaintext backup')
    print('::notice title=Native backup::Saved encrypted backup through native GUI', flush=True)
    subprocess.run(['xdotool', 'key', 'Escape'], check=True); time.sleep(1)
    click('Site Manager'); time.sleep(1)
    settext('Site name:', 'after-backup-site')
    settext('Host name:', 'after.example.test')
    before=(appdir / 'sshboss.dat').read_bytes()
    click('Save')
    wait_for(lambda: (appdir / 'sshboss.dat').read_bytes() != before, 'second site saved')
    after=(appdir / 'sshboss.dat').read_bytes()
    subprocess.run(['xdotool', 'key', 'Escape'], check=True); time.sleep(1)
    click('Options'); click('Full application backup…'); time.sleep(1)
    def open_restore_chooser():
        click('Backup file (restore):')
        wait_for(lambda: find('Select File', 'file chooser'), 'file chooser open')

    def enter_restore_path(value):
        chooser = wait_for(lambda: find('Select File', 'file chooser'), 'restore chooser')

        def focus_chooser():
            # Do not send Ctrl+L to whichever window happens to be active.
            result = subprocess.run(['xdotool', 'search', '--onlyvisible', '--name', '^Select File$'],
                                    check=True, capture_output=True, text=True)
            windows = result.stdout.splitlines()
            if len(windows) != 1:
                raise RuntimeError('restore chooser window is missing or ambiguous')
            subprocess.run(['xdotool', 'windowactivate', '--sync', windows[0]], check=True)

        def focused_location():
            # Ctrl+L creates/focuses the GTK location entry asynchronously.
            # Restrict the search to this chooser and never inspect passwords.
            return focused_location_entry(nodes(chooser), pyatspi.STATE_FOCUSED)

        def wait_location():
            return wait_for_location(focused_location,
                diagnostics=lambda: location_diagnostics(nodes(chooser), pyatspi.STATE_FOCUSED),
                report=lambda details: print('::notice title=Chooser input metadata::'
                    + (' | '.join(details) or 'no input nodes observed'), flush=True))

        def accept_chooser():
            button = wait_for(lambda: next((obj for obj in nodes(chooser)
                if obj.name == 'Open' and obj.getRoleName() == 'push button'
                and obj.getState().contains(pyatspi.STATE_SENSITIVE)), None), 'chooser Open button')
            act(button)

        enter_verified_path(value, focus_chooser=focus_chooser,
            reveal_location=lambda: subprocess.run(['xdotool', 'key', '--clearmodifiers', 'ctrl+l'], check=True),
            wait_location=wait_location,
            set_location=lambda obj, text: obj.queryEditableText().setTextContents(text),
            read_location=lambda obj: obj.queryText().getText(0, -1), accept=accept_chooser)

    def dismiss_restore_chooser():
        # Cancel the entire chooser, not just a nested GTK error dialogue.
        # Reopening and re-entering the file is required: closing a chooser
        # alone says nothing about whether the page received a selected file.
        for _ in range(3):
            if not find('Select File', 'file chooser'): break
            subprocess.run(['xdotool', 'key', 'Escape'], check=True)
            time.sleep(1)
        wait_for(lambda: not find('Select File', 'file chooser'), 'chooser dismissal')

    select_existing_file(
        backup, open_chooser=open_restore_chooser, enter_path=enter_restore_path,
        wait_closed=lambda: wait_for(lambda: not find('Select File', 'file chooser'), 'file chooser close'),
        dismiss=dismiss_restore_chooser,
        notice=lambda message: print('::notice title=Native chooser retry::'+message, flush=True))
    click('Replace saved sessions, vault SSH keys and settings on this device')
    settext('Backup password:', 'incorrect backup password')
    click('Restore backup')
    time.sleep(8)
    texts=[]
    for obj in nodes(desktop):
        try:
            content=obj.queryText().getText(0,-1)
            if content and any(k in content.lower() for k in ['wrong backup','choose a full backup','confirm replacing','restore failed','corrupted backup']): texts.append(content[:300])
        except Exception: pass
    if not any('Wrong backup password or corrupted backup' in text for text in texts): raise RuntimeError('Wrong backup password was not rejected: ' + ' | '.join(texts))
    if (appdir / 'sshboss.dat').read_bytes() != after: raise RuntimeError('Wrong backup password changed the vault')
    settext('Backup password:', 'independent backup password')
    click('Restore backup')
    wait_for(lambda: (appdir / 'sshboss.dat').read_bytes() != after, 'successful restore', 90)
    if (appdir / 'sshboss.dat').read_bytes() == after: raise RuntimeError('Restore did not replace vault')
    subprocess.run(['xdotool', 'key', 'Escape'], check=True); time.sleep(1)
    wait_for(lambda: any((o.name or '').startswith('smoke-site SFTP') for o in nodes(desktop)), 'restored original site')
    if any((o.name or '').startswith('after-backup-site SFTP') for o in nodes(desktop)): raise RuntimeError('Restore retained later session')
    print('::notice title=Native restore::Wrong password preserved vault and correct password restored the original site', flush=True)
    click('Preferences'); time.sleep(1)
    click('Confirmations & Logging'); time.sleep(1)
    click('Change vault password…'); time.sleep(1)
    old=(appdir / 'sshboss.dat').read_bytes()
    settext('Current vault password:', 'incorrect vault password')
    settext('New vault password:', 'new vault password')
    settext('Confirm new vault password:', 'new vault password')
    click('Change vault password', 'push button'); time.sleep(5)
    if (appdir / 'sshboss.dat').read_bytes() != old: raise RuntimeError('Wrong vault password changed the vault')
    settext('Current vault password:', 'correct vault password')
    settext('New vault password:', 'new vault password')
    settext('Confirm new vault password:', 'new vault password')
    click('Change vault password', 'push button')
    wait_for(lambda: (appdir / 'sshboss.dat').read_bytes() != old, 'native password change', 90)
    time.sleep(3)
    app.terminate(); app.wait(timeout=20)
    app=subprocess.Popen([str(appdir / 'sshboss-gui')], env=env, cwd=str(home), stdout=log, stderr=log)
    for _ in range(90):
        p=subprocess.run(['xdotool','search','--onlyvisible','--pid',str(app.pid),'--name','^SSHBoss'],capture_output=True,text=True)
        if p.returncode == 0: break
        if app.poll() is not None: raise RuntimeError('application exited on restart')
        time.sleep(1)
    else: raise RuntimeError('window did not restart')
    subprocess.run(['xdotool','windowactivate','--sync',p.stdout.splitlines()[0]],check=True); time.sleep(8)
    subprocess.run(['xdotool','type','correct vault password'],check=True)
    subprocess.run(['xdotool','key','Return'],check=True); time.sleep(5)
    import fcntl
    def locked():
        with (appdir / 'sshboss.dat.lock').open('r+b') as lock:
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                fcntl.flock(lock,fcntl.LOCK_UN)
                return False
            except BlockingIOError: return True
    if locked(): raise RuntimeError('Old password unlocked rekeyed vault')
    subprocess.run(['xdotool','type','new vault password'],check=True)
    subprocess.run(['xdotool','key','Return'],check=True)
    wait_for(locked, 'new password unlock', 90)
    print('::notice title=Native password change::New password unlocks after restart; old password is rejected', flush=True)

    # Move the executable and vault together only after the first process exits.
    # Use a different config root to prove the saved site came from the vault.
    app.terminate(); app.wait(timeout=20)
    original = (appdir / 'sshboss.dat').read_bytes()
    moved = root / 'moved app'; moved.mkdir()
    shutil.copy2(appdir / 'sshboss-gui', moved / 'sshboss-gui')
    shutil.copy2(appdir / 'sshboss.dat', moved / 'sshboss.dat')
    moved_config = root / 'moved config'; moved_config.mkdir()
    moved_env = dict(env, SSHBOSS_CONFIG_DIR=str(moved_config))
    app=subprocess.Popen([str(moved / 'sshboss-gui')], env=moved_env, cwd=str(home), stdout=log, stderr=log)
    for _ in range(90):
        p=subprocess.run(['xdotool','search','--onlyvisible','--pid',str(app.pid),'--name','^SSHBoss'],capture_output=True,text=True)
        if p.returncode == 0: break
        if app.poll() is not None: raise RuntimeError('moved application exited')
        time.sleep(1)
    else: raise RuntimeError('moved application window not found')
    subprocess.run(['xdotool','windowactivate','--sync',p.stdout.splitlines()[0]],check=True); time.sleep(8)
    subprocess.run(['xdotool','type','new vault password'],check=True)
    subprocess.run(['xdotool','key','Return'],check=True)
    wait_for(lambda: any((o.name or '').startswith('smoke-site SFTP') for o in nodes(desktop)), 'saved site after moving executable and vault', 90)
    if (appdir / 'sshboss.dat').read_bytes() != original: raise RuntimeError('Moving the app changed the original vault')
    if (moved / 'sshboss.dat').stat().st_mode & 0o777 != 0o600: raise RuntimeError('Moved vault permissions are not private')
    if (moved_config / 'sshboss.dat').exists() or (home / 'sshboss.dat').exists(): raise RuntimeError('Vault created in wrong directory')
    print('::notice title=Portable move::Moved executable and vault reopened with saved site using a new configuration directory', flush=True)

except Exception as exc:
    print(f'::notice title=Native paths::root={root} exists={root.is_dir()}; '
          f'home={home} exists={home.is_dir()}; cwd={Path.cwd()}', flush=True)
    if 'backup' in locals():
        print(f'::notice title=Native backup path::path={backup} exists={backup.is_file()}', flush=True)
    import traceback
    print("::error title=Native automation::" + traceback.format_exc().replace("\n", "%0A"), flush=True)
    raise
finally:
    if second is not None and second.poll() is None:
        second.terminate(); second.wait(timeout=20)
    if app.poll() is None: app.terminate()
    if wm.poll() is None: wm.terminate()
    app.wait(); wm.wait(); log.close()
    shutil.rmtree(root, ignore_errors=True)
