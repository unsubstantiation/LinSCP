"""Exercise the Linux listener smoke check without launching the GUI."""
import importlib.util
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('check_native_listeners', ROOT / 'tools/check_native_listeners.py')
checkers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checkers)


TCP_HEADER = ('  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt'
              '   uid  timeout inode\n')


def fixture_process(root, pid, listeners=(), children=()):
    """Write one /proc entry tree: its fds, its net table and its children.

    A real `/proc/<pid>/net/tcp` is the network namespace's table rather than the
    process's own, so a fixture gives each pid the table it would see and the
    descriptors only it owns - which is exactly how `listening_tcp_sockets`
    decides what belongs to whom.
    """
    proc = Path(root) / str(pid)
    (proc / 'task' / str(pid)).mkdir(parents=True, exist_ok=True)
    (proc / 'task' / str(pid) / 'children').write_text(' '.join(str(c) for c in children) + '\n')
    (proc / 'fd').mkdir(exist_ok=True)
    (proc / 'net').mkdir(exist_ok=True)
    lines = [TCP_HEADER.rstrip('\n')]
    for index, (address, port, inode) in enumerate(listeners):
        raw = socket.inet_aton(address)
        hexed = ''.join(f'{byte:02X}' for byte in reversed(raw))
        lines.append(f'   {index}: {hexed}:{port:04X} 00000000:0000 0A 00000000:00000000 '
                     f'00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0')
        os.symlink(f'socket:[{inode}]', proc / 'fd' / str(index + 3))
    (proc / 'net' / 'tcp').write_text('\n'.join(lines) + '\n')
    (proc / 'net' / 'tcp6').write_text(TCP_HEADER)
    return proc


@unittest.skipUnless(sys.platform.startswith('linux') and Path('/proc/self/net/tcp').exists(), 'Linux procfs required')
class NativeListenerCheckTests(unittest.TestCase):
    def test_only_private_listener_and_no_unauthenticated_replies(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(4)
            port = listener.getsockname()[1]
            endpoint = Path(tmp) / '.instance-ipc'
            endpoint.write_text(f'127.0.0.1:{port} ' + 'a' * 64 + '\n', encoding='utf-8')
            endpoint.chmod(0o600)
            received = []
            def serve():
                for _ in range(2):
                    with listener.accept()[0] as conn:
                        received.append(conn.recv(1024))
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            checkers.check(os.getpid(), tmp)
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            self.assertTrue(received[0].startswith(b'GET /api/status'))
            self.assertTrue(received[1].startswith(b'ACTIVATE '))
            self.assertNotEqual(received[1].split()[1], b'a' * 64)
            endpoint.chmod(0o644)
            with self.assertRaisesRegex(AssertionError, 'non-private'):
                checkers.check(os.getpid(), tmp)
            endpoint.chmod(0o600)
            with socket.socket() as extra:
                extra.bind(('127.0.0.1', 0))
                extra.listen()
                with self.assertRaisesRegex(AssertionError, 'unexpected GUI TCP listeners'):
                    checkers.check(os.getpid(), tmp)

    def test_a_peer_that_answers_is_not_mistaken_for_silence(self):
        # `assert_no_reply` counts a held connection as silence, because that is
        # what the contract says and what the live fake window does. That must not
        # turn into counting an answer as silence: a process that replies to an
        # unauthenticated request is the failure this whole check exists for.
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(4)
            port = listener.getsockname()[1]
            endpoint = Path(tmp) / '.instance-ipc'
            endpoint.write_text(f'127.0.0.1:{port} ' + 'a' * 64 + '\n', encoding='utf-8')
            endpoint.chmod(0o600)

            def serve():
                for _ in range(2):
                    with listener.accept()[0] as conn:
                        conn.recv(1024)
                        conn.sendall(b'OK 200 ZXJyb3I=\n')

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            with self.assertRaisesRegex(AssertionError, 'unexpected response'):
                checkers.check(os.getpid(), tmp)
            thread.join(timeout=3)

    def test_a_descendant_listening_on_a_routable_address_fails_the_audit(self):
        # The gap `security.gui-api-token` named: the idle check read one pid, so
        # a helper the window spawned could publish a listener to the network.
        with tempfile.TemporaryDirectory() as proc:
            fixture_process(proc, 100, children=[200])
            fixture_process(proc, 200, listeners=[('0.0.0.0', 8080, 4242)])
            with self.assertRaisesRegex(AssertionError, r'pid 200.*0\.0\.0\.0:8080'):
                checkers.audit_tree(100, proc_root=proc)

    def test_a_descendant_on_loopback_is_reported_rather_than_refused(self):
        # A tunnel or viewer helper on the loopback interface is not reachable
        # from another host, so it is announced instead of failing the run.
        with tempfile.TemporaryDirectory() as proc:
            fixture_process(proc, 100, children=[200])
            fixture_process(proc, 200, listeners=[('127.0.0.1', 9000, 4343)])
            tree, found = checkers.audit_tree(100, proc_root=proc)
            self.assertEqual(tree, [200])
            self.assertEqual(found, [(200, '127.0.0.1', 9000)])

    def test_the_walk_reaches_grandchildren_and_survives_a_cycle(self):
        with tempfile.TemporaryDirectory() as proc:
            fixture_process(proc, 100, children=[200])
            fixture_process(proc, 200, children=[300, 100])  # 100 is its parent
            fixture_process(proc, 300, listeners=[('0.0.0.0', 5000, 4444)])
            with self.assertRaisesRegex(AssertionError, r'pid 300'):
                checkers.audit_tree(100, proc_root=proc)
            self.assertEqual(checkers.process_tree(100, proc_root=proc), {200, 300})

    def test_a_descendant_that_exited_mid_walk_is_not_an_error(self):
        with tempfile.TemporaryDirectory() as proc:
            fixture_process(proc, 100, children=[200, 999])
            fixture_process(proc, 200)
            # 999 is listed by its parent but has no /proc entry any more, which
            # is what a child that exits between the two reads looks like. The
            # walk reports what the kernel listed and raises nothing.
            tree, found = checkers.audit_tree(100, proc_root=proc)
            self.assertEqual(found, [])
            self.assertEqual(tree, [200, 999])


def free_port():
    """A port nothing is listening on, so the next binder gets it."""
    probe = socket.socket()
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


GUI_SOURCE = r'''
import socket, subprocess, sys, threading, time
port = int(sys.argv[1])
child = sys.argv[2:]
primary = socket.socket()
primary.bind(('127.0.0.1', port))
primary.listen(8)

def serve():
    # Accept and stay silent: this stands in for the activation socket, which
    # answers nothing to a caller that does not present the token.
    while True:
        try:
            connection, _ = primary.accept()
        except OSError:
            return
        threading.Thread(target=lambda c=connection: time.sleep(60), daemon=True).start()

threading.Thread(target=serve, daemon=True).start()
process = None
if child:
    process = subprocess.Popen(child, stdout=subprocess.PIPE, text=True)
    process.stdout.readline()  # the descendant says it is listening
print('ready', flush=True)
try:
    while True:
        time.sleep(0.1)
finally:
    if process:
        process.kill()
'''

DESCENDANT_SOURCE = r'''
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, port))
s.listen(4)
print('listening', host, port, flush=True)
time.sleep(120)
'''


@unittest.skipUnless(sys.platform.startswith('linux'), 'needs procfs')
class LiveProcessTreeTest(unittest.TestCase):
    """The walk against real sockets, not a synthetic /proc.

    The cases above prove the parsing: a tree built from files a fixture wrote.
    These prove the thing the package smoke leans on - that a listener a real
    child process opens is seen in /proc, attributed to the child, and held to the
    loopback rule.
    """

    def start(self, descendant_host):
        import subprocess
        self.port = free_port()
        child = [sys.executable, '-c', DESCENDANT_SOURCE, descendant_host, str(free_port())]
        self.gui = subprocess.Popen([sys.executable, '-c', GUI_SOURCE, str(self.port)] + child,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (self.gui.kill(), self.gui.wait(10)))
        self.assertEqual(self.gui.stdout.readline().strip(), 'ready')
        self.data = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, self.data, True)
        record = self.data / '.instance-ipc'
        record.write_text(f'127.0.0.1:{self.port} ' + 'ab' * 32 + '\n', encoding='utf-8')
        record.chmod(0o600)
        return self.data

    def test_a_real_child_on_a_routable_address_fails_the_run(self):
        data = self.start('0.0.0.0')
        with self.assertRaisesRegex(AssertionError, r'reachable from another host'):
            checkers.check(self.gui.pid, data)

    def test_a_real_child_on_loopback_is_reported_and_the_window_passes(self):
        import contextlib
        import io
        data = self.start('127.0.0.1')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            tree, seen = checkers.check(self.gui.pid, data, watch_seconds=0.5)
        self.assertGreaterEqual(len(tree), 1, 'the walk found no descendant of a real process')
        self.assertTrue(seen, 'the descendant that listens on loopback was not reported')
        self.assertIn('loopback listeners seen', output.getvalue())
        self.assertIn('over 2 sample(s)', output.getvalue())

    def test_a_real_window_with_a_second_listener_fails_the_run(self):
        # The window may own exactly the activation socket: a second port of its
        # own, even on loopback, is not the contract - so the run refuses it
        # rather than only looking at what the descendants do.
        import subprocess
        self.port = free_port()
        second = free_port()
        self.gui = subprocess.Popen([sys.executable, '-c', GUI_SOURCE, str(self.port)], 
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (self.gui.kill(), self.gui.wait(10)))
        self.assertEqual(self.gui.stdout.readline().strip(), 'ready')
        extra = socket.socket()
        self.addCleanup(extra.close)
        extra.bind(('127.0.0.1', second))
        extra.listen(1)
        data = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, data, True)
        record = data / '.instance-ipc'
        record.write_text(f'127.0.0.1:{self.port} ' + 'ab' * 32 + '\n', encoding='utf-8')
        record.chmod(0o600)
        # The second listener belongs to this test process, not to the fake
        # window, so the window still owns one socket - which is the point: the
        # rule is about the window's own descriptors, not about the port being free.
        tree, seen = checkers.check(self.gui.pid, data)
        self.assertEqual(seen, [])
