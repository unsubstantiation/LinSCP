import { build } from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(uiRoot, '..');
const distDir = path.join(uiRoot, 'dist');
const legacyWebDir = path.join(repoRoot, 'source', 'gui', 'web');

// The in-app version is the build's Alaska Standard Time (UTC-9, fixed: AKST
// does not observe daylight saving) stamp: VYYYY-MM-DD-HH-MM, minutes
// precision, the minute the build ran. SOURCE_DATE_EPOCH, when set, pins the
// instant so reproducible builds stamp the same string.
function buildStamp() {
  const configured = process.env.SOURCE_DATE_EPOCH;
  const seconds = configured === undefined ? Math.floor(Date.now() / 1000) : Number(configured);
  if (!Number.isInteger(seconds) || seconds <= 0) {
    throw new Error(`SOURCE_DATE_EPOCH must be a positive whole number of seconds, got: ${configured}`);
  }
  // Shift, then read the UTC fields: those are the AKST wall-clock fields.
  const akst = new Date((seconds - 9 * 3600) * 1000).toISOString();
  return `V${akst.slice(0, 10)}-${akst.slice(11, 13)}-${akst.slice(14, 16)}`;
}
const BUILD_STAMP = buildStamp();

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

await build({
  entryPoints: [path.join(uiRoot, 'src', 'index.ts')],
  outfile: path.join(distDir, 'sshboss-core.mjs'),
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: ['es2022'],
  sourcemap: false,
});

const iifeResult = await build({
  entryPoints: [path.join(uiRoot, 'src', 'index.ts')],
  bundle: true,
  write: false,
  format: 'iife',
  globalName: 'SSHBossCore',
  platform: 'browser',
  target: ['es2022'],
});
const iifeCode = iifeResult.outputFiles[0].text;
fs.writeFileSync(path.join(distDir, 'sshboss-core.iife.js'), iifeCode, 'utf8');

// The editor is its own bundle with its own global: the page only needs it
// when the editor modal opens, and keeping it out of sshboss-core keeps each
// piece focused. It is inlined into the built page below, exactly like the
// core bundle, so there is one file to serve and CSP stays unchanged.
const editorResult = await build({
  entryPoints: [path.join(uiRoot, 'src', 'editor.ts')],
  bundle: true,
  write: false,
  format: 'iife',
  globalName: 'SSHBossEditor',
  platform: 'browser',
  target: ['es2022'],
  // Only this bundle is minified: it ships the whole CodeMirror toolchain,
  // which unminified is ten times the core's size.
  minify: true,
});
const editorIifeCode = editorResult.outputFiles[0].text;
fs.writeFileSync(path.join(distDir, 'sshboss-editor.iife.js'), editorIifeCode, 'utf8');

fs.copyFileSync(
  path.join(legacyWebDir, 'theme.css'),
  path.join(distDir, 'theme.css'),
);
fs.copyFileSync(
  path.join(legacyWebDir, 'icon.svg'),
  path.join(distDir, 'icon.svg'),
);
const rawHtml = fs.readFileSync(path.join(legacyWebDir, 'index.html'), 'utf8').replace(/\r\n/g, '\n');

// Inline the dialog controller so the shipped page remains a single HTML
// asset, while the source page can load the same controller as a script.
const keySessionTag = '<script src="key-session.js"></script>';
if (rawHtml.split(keySessionTag).length !== 2) {
  throw new Error('Expected exactly one key-session.js script in the source page');
}
const keySessionCode = fs.readFileSync(path.join(legacyWebDir, 'key-session.js'), 'utf8');
if (/<\/script/i.test(keySessionCode)) throw new Error('key-session.js cannot contain an HTML script terminator');

const anchor = '  async function api(url, options) {\n    options = options || {};';
if (!rawHtml.includes(anchor)) {
  throw new Error('Expected api(url, options) entrypoint in source/gui/web/index.html');
}

// The page's own `api()` is the native implementation; the bundle only has to
// hand it the transport, the shared components and the shell mount. The shim
// ends by re-emitting the anchor so the page's function body stays intact.
const nativeShim = `  window.SSHBossTransport = window.SSHBossCore
    ? window.SSHBossCore.createTransport({ host: window })
    : null;

  // The local root switcher is a real component with behaviour (SAF picker,
  // root matching, empty-list handling), so it is not re-implemented in the
  // page. The page only borrows an instance and owns the DOM element.
  window.SSHBossCore.localRootSwitcher = function (options) {
    return new window.SSHBossCore.LocalRootSwitcher(options);
  };
  window.SSHBossCore.requestAndroidFolder = function () {
    return window.SSHBossCore.requestSafTree();
  };

  // The touch shell (bottom navigation, swipe, long-press selection and the
  // terminal extra-key row) is one component with real behaviour, so it lives
  // in the shared bundle as well. The page owns the elements and the actions;
  // every host - the desktop window and the Android app - mounts this same
  // object, which is why the narrow layout behaves the same in both.
  window.SSHBossCore.mountAppShell = function (options) {
    return new window.SSHBossCore.AppShell(options);
  };

  // A terminal window ("terminal-term-1") and the Android app show one
  // terminal and nothing else. Which one is inside the window's own label,
  // because the window was opened for exactly one terminal and a window that
  // guessed would be able to attach to a shell nobody asked it to show.
  //
  // The label comes from the shell's own window metadata rather than from a
  // guess about the URL: the page is the same document in every window, so the
  // window is the only thing that says which terminal this one is for.
  window.SSHBossCore.terminalWindowLabel = function () {
    try {
      const internals = window.__TAURI_INTERNALS__;
      const label = internals && internals.metadata && internals.metadata.currentWindow
        ? internals.metadata.currentWindow.label
        : null;
      return typeof label === 'string' && label ? label : null;
    } catch (error) {
      return null;
    }
  };
  window.SSHBossCore.terminalWindow = function (options) {
    return new window.SSHBossCore.TerminalWindow(options);
  };

  async function api(url, options) {
    options = options || {};`;

// The same stamp every host that bundles this page shows: the desktop
// window, the Android app. Inserted before the bundle, so the page's own
// script sees it; a page served without the build (the bare source tree)
// reads the absence and prints no version line.
const buildVersionLine = `window.SSHBossBuildVersion = ${JSON.stringify(BUILD_STAMP)};`;

const pageScriptAnchor = '  <script>\n  // Catalog data is generated';
if (rawHtml.split(pageScriptAnchor).length !== 2) throw new Error('Expected exactly one page script anchor');
const distHtml = rawHtml
  .replace(keySessionTag, () => `<script>\n${keySessionCode}\n</script>`)
  .replace(pageScriptAnchor, () => `  <script>\n${buildVersionLine}\n${iifeCode}\n${editorIifeCode}</script>\n<script>\n  // Catalog data is generated`)
  .replace(anchor, nativeShim);

fs.writeFileSync(path.join(distDir, 'index.html'), distHtml, 'utf8');
console.log(`Built ui/dist (sshboss-core.mjs, sshboss-core.iife.js, sshboss-editor.iife.js, index.html, theme.css). Version: ${BUILD_STAMP}`);
