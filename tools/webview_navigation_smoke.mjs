// Drives a real navigation attempt through a running packaged WebView and
// refuses to accept a document that moved.
//
// The navigation policy itself is a Rust predicate
// (crates/linscp-tauri/src/navigation.rs) with unit tests, and the shipped page
// has no navigation sinks (tools/tests/test_native_ipc_policy.py). Neither
// proves the packaged application actually consults the predicate, because the
// guard is reached through the WebView engine's own callback: WebKitGTK's
// decide-policy, WebView2's NavigationStarting, Android's
// shouldOverrideUrlLoading. This script is that proof, over the remote
// inspection channel each engine exposes:
//
//   Linux    WEBKIT_INSPECTOR_SERVER=127.0.0.1:<port>  (WebKitGTK)
//   Windows  --remote-debugging-port=<port>            (WebView2)
//   Android  webview_devtools_remote_<pid> via adb     (tools/android_emulator_smoke.mjs)
//
// The channel is a property of the test harness, not of the shipped build: the
// packaged application is started normally and nothing in this repository
// enables remote inspection for a user.
//
// Usage:
//   node tools/webview_navigation_smoke.mjs --port 9333 [--match tauri]
//                                           [--probe] [--timeout 60]
//
// --probe reports what the channel offered and exits 0 even when no inspectable
// page appeared, which is how a new platform is surveyed before the check is
// made mandatory. Without it, a missing page fails the run.
import assert from 'node:assert/strict';

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const at = args.indexOf(`--${name}`);
  return at === -1 ? fallback : args[at + 1];
};
const port = Number(option('port', ''));
assert.ok(Number.isInteger(port) && port > 0 && port < 65536, 'a debugging port is required');
const match = String(option('match', 'tauri'));
const probe = args.includes('--probe');
const timeout = Number(option('timeout', '90')) * 1000;
const report = { port, match, probe, channel: 'unavailable', targets: null, before: null, after: null };
const finish = code => { console.log(JSON.stringify(report)); process.exit(code); };

const deadline = Date.now() + timeout;
let pages = null;
let page = null;
while (Date.now() < deadline) {
  try {
    pages = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
    page = Array.isArray(pages)
      ? pages.find(item => item.type === 'page' && item.webSocketDebuggerUrl && item.url.includes(match))
      : null;
    if (page) break;
  } catch (error) {
    report.error = String(error?.message ?? error);
  }
  await new Promise(resolve => setTimeout(resolve, 1000));
}
report.targets = Array.isArray(pages) ? pages.map(item => ({ type: item.type, url: item.url })) : pages;
if (!page) {
  // No inspectable page: either the engine build ignores the environment, or the
  // webview is not inspectable. Reporting beats guessing.
  report.channel = 'no-inspectable-page';
  finish(probe ? 0 : 1);
}
report.channel = 'inspector';
report.document = page.url;

const socket = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('inspector websocket did not open')), 20000);
  socket.onopen = () => { clearTimeout(timer); resolve(); };
  socket.onerror = event => { clearTimeout(timer); reject(new Error(`inspector websocket failed: ${event?.message ?? event}`)); };
});
let nextId = 0;
async function evaluate(expression, wait = 15000) {
  const id = ++nextId;
  const message = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('inspector evaluation timed out')), wait);
    socket.onmessage = event => {
      const parsed = JSON.parse(event.data);
      if (parsed.id !== id) return;
      clearTimeout(timer);
      resolve(parsed);
    };
    socket.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression, returnByValue: true } }));
  });
  if (message.error) throw new Error(`inspector refused the evaluation: ${JSON.stringify(message.error)}`);
  const value = message.result?.result?.value;
  if (message.result?.wasThrown || message.result?.exceptionDetails) {
    throw new Error(`evaluation threw: ${JSON.stringify(message.result)}`);
  }
  return value;
}
// WebKit wants the domain enabled before it answers; WebView2 does not care.
try {
  socket.send(JSON.stringify({ id: ++nextId, method: 'Runtime.enable' }));
  await new Promise(resolve => setTimeout(resolve, 300));
} catch (_) { /* an engine without domains still answers Runtime.evaluate */ }

const state = () => evaluate(
  'JSON.stringify({href: location.href, title: document.title, ready: document.readyState,'
  + ' transport: window.LinSCPTransport?.mode ?? null,'
  + ' marker: !!document.getElementById("localPane")})');
// The report is the evidence, so a refusal that did not happen is reported
// rather than thrown away with a bare stack trace.
try {
  report.before = JSON.parse(String(await state()));
  assert.ok(report.before.href.includes(match),
    `the packaged document is not the application page: ${JSON.stringify(report.before)}`);

  // Both attempts are what a shaped launch answer, a hostile server listing or
  // an injected script would use to leave the application document.
  await evaluate(
    "(() => { setTimeout(() => { location.href = 'https://example.com/';"
    + " window.open('https://evil.example.test/window.html', '_blank'); }, 0); return true; })()");
  await new Promise(resolve => setTimeout(resolve, 5000));
  report.after = JSON.parse(String(await state()));

  assert.equal(report.after.href, report.before.href,
    `the packaged WebView left the application document: ${JSON.stringify(report.after)}`);
  assert.equal(report.after.marker, true,
    `the packaged WebView is not showing the application page any more: ${JSON.stringify(report.after)}`);
  assert.equal(report.after.ready, 'complete',
    `the packaged WebView document is not usable after the refused navigation: ${JSON.stringify(report.after)}`);
  report.result = 'refused';
  socket.close();
  finish(0);
} catch (error) {
  report.result = 'navigation-not-refused';
  report.error = String(error?.message ?? error);
  try { socket.close(); } catch (_) { /* the page may already be gone */ }
  finish(1);
}
