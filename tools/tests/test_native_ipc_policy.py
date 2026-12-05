"""Static checks for shipped WebView configuration, not a runtime isolation proof."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeIpcPolicyTests(unittest.TestCase):
    def test_capability_does_not_grant_remote_web_origins(self):
        capabilities = ROOT / 'crates/sshboss-tauri/capabilities'
        for path in capabilities.glob('*.json'):
            policy = json.loads(path.read_text(encoding='utf-8'))
            self.assertNotIn('remote', policy, f'{path}: remote origins require security review')
            self.assertEqual(set(policy['windows']), {'main', 'terminal-*'})

    def test_no_configuration_window_allows_new_windows(self):
        """`window.open` must stay refused: Tauri's default is Deny, and any
        `onNewWindow` allowance would hand the page (or a shaped launch answer)
        a way to open remote content in a SSHBoss-labelled window."""
        config = json.loads((ROOT / 'crates/sshboss-tauri/tauri.conf.json').read_text(encoding='utf-8'))
        for window in config['app']['windows']:
            self.assertNotIn('onNewWindow', window, f"{window.get('label')}: new windows must stay denied")
            self.assertNotIn('on_new_window', window, f"{window.get('label')}: new windows must stay denied")

    def test_navigation_policy_is_registered_for_every_webview(self):
        """The guard lives in a plugin, which is what makes it apply to the
        window declared in `tauri.conf.json` too: no builder in this repository
        ever sees that window, so a builder-only guard would miss the main one."""
        shell = (ROOT / 'crates/sshboss-tauri/src/lib.rs').read_text(encoding='utf-8')
        name = shell.index('"sshboss-navigation"')
        registration = shell[shell.rindex('.plugin(', 0, name):name]
        self.assertIn('tauri::plugin::Builder', registration,
                      'the guard must be a plugin, not a builder hook: a builder hook never sees the configured window')
        handler = registration + shell[name:shell.index('.build()', name)]
        self.assertIn('.on_navigation(', handler)
        self.assertIn('navigation::allow_webview_navigation(url.as_str())', handler,
                      'the navigation handler must be the reviewed predicate')
        policy = (ROOT / 'crates/sshboss-tauri/src/navigation.rs').read_text(encoding='utf-8')
        # The predicate decides from a parsed URL, never from a prefix or a
        # substring test, which is what lets lookalike hosts through.
        self.assertIn('url::Url::parse', policy)
        self.assertIn('fn is_application_origin', policy)

    def test_shipped_pages_do_not_open_windows_or_navigate_from_data(self):
        for path in [ROOT / 'source/gui/web/index.html', ROOT / 'ui/dist/index.html']:
            if not path.exists():
                continue
            page = path.read_text(encoding='utf-8')
            self.assertNotIn('window.open(', page, f'{path}: a data-driven window.open is a navigation sink')
            for sink in ['location.href =', 'location.assign(', 'location.replace(']:
                self.assertNotIn(sink, page, f'{path}: {sink} is a navigation sink')

    def test_packaged_webview_connect_policy_is_limited_to_ipc(self):
        config = json.loads((ROOT / 'crates/sshboss-tauri/tauri.conf.json').read_text(encoding='utf-8'))
        directives = dict(part.strip().split(None, 1) for part in config['app']['security']['csp'].split(';') if part.strip())
        self.assertEqual(set(directives['connect-src'].split()), {'ipc:', 'http://ipc.localhost'})
        self.assertEqual(directives['default-src'], "'self'")
        # Inline scripts currently remain allowed: this is not an XSS defense.
        self.assertIn("'unsafe-inline'", directives['script-src'])
