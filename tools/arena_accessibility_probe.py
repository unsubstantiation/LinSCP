import os, subprocess, time, sys
from pathlib import Path
import pyatspi
root = Path(os.environ['RUNNER_TEMP']) / 'linscp-atspi'
root.mkdir(exist_ok=True)
appdir = root / 'app'; appdir.mkdir(exist_ok=True)
config = root / 'config'; config.mkdir(exist_ok=True)
subprocess.run(['cp', os.environ['GITHUB_WORKSPACE'] + '/target/release/linscp-gui', str(appdir / 'linscp-gui')], check=True)
env = dict(os.environ, LINSCP_CONFIG_DIR=str(config), WEBKIT_DISABLE_COMPOSITING_MODE='1', WEBKIT_DISABLE_DMABUF_RENDERER='1', LIBGL_ALWAYS_SOFTWARE='1', NO_AT_BRIDGE='0')
wm=subprocess.Popen(['openbox'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
app=subprocess.Popen([str(appdir / 'linscp-gui')], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(90):
        p=subprocess.run(['xdotool','search','--onlyvisible','--pid',str(app.pid),'--name','^LinSCP'],capture_output=True,text=True)
        if p.returncode == 0: break
        time.sleep(1)
    else: raise RuntimeError('window not found')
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
                if name and role in ['push button','text','password text','check box','combo box','menu item','label','dialog']: values.append(role+':'+name)
            except Exception: pass
        print('::notice title='+label+'::'+ ' | '.join(values)[:10000], flush=True)
    site=find('Site Manager','push button')
    if not site: raise RuntimeError('site manager missing')
    act(site); time.sleep(3); dump('Site dialog')
    subprocess.run(['xdotool','key','Escape'],check=True); time.sleep(2)
    option=find('Options','combo box')
    if not option: raise RuntimeError('options missing')
    act(option); time.sleep(2); dump('Options menu')

finally:
    app.terminate(); wm.terminate(); app.wait(); wm.wait()
