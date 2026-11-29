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
    out=[]
    def walk(obj, depth):
        if depth > 18: return
        try:
            name=obj.name or ''; role=obj.getRoleName()
            if name and ('LinSCP' in name or 'backup' in name.lower() or 'preferences' in name.lower() or 'site' in name.lower() or name in ['Tools','Options']): out.append(f'{role}:{name}')
            for child in obj: walk(child, depth+1)
        except Exception: pass
    walk(desktop,0)
    print('::notice title=Accessibility probe::'+ (' | '.join(out)[:4000] or 'No accessible controls found'), flush=True)
    if not out: raise RuntimeError('no accessible controls')
finally:
    app.terminate(); wm.terminate(); app.wait(); wm.wait()
