"""Exercise the Android listener surface check against recorded /proc tables.

The fixtures are the shape a device reports, not a live device: attribution is by
UID, so the same parsing decides for a real app and for these tables.
"""
import importlib.util
from pathlib import Path
import socket
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('check_android_listeners', ROOT / 'tools/check_android_listeners.py')
listeners = importlib.util.module_from_spec(spec)
spec.loader.exec_module(listeners)

PACKAGE = 'com.fairuniversal.sshboss'
UID = 10123
ADB_UID = 0
FIXTURE_PORT = 9000
HEADER = ('  sl  local_address rem_address   st tx_queue rx_queue tr tm->when '
          'retrnsmt   uid  timeout inode')


def row(index, local, state, uid, remote='00000000:0000'):
    return (f'{index:>4}: {local} {remote} {state} 00000000:00000000 00:00000000 '
            f'00000000 {uid:>5}        0 {40000 + index} 1 0000000000000000 100 0 0 10 0')


# What the harness sees while the smoke runs: adb reversed the fixture port, so
# adbd listens on it, and the app holds an outbound connection to it.
LIVE_TCP = '\n'.join([
    HEADER,
    row(0, '0100007F:2328', '0A', ADB_UID),                      # reversed fixture
    row(1, '0100007F:C000', '01', UID, '0100007F:2328'),         # ours, ESTABLISHED
])


def runner(tcp='', tcp6='', listing=None):
    """A stand-in for adb that serves the tables this check reads."""
    calls = []

    def run(arguments):
        calls.append(tuple(arguments))
        if arguments[:2] == ['shell', 'cat']:
            return {'/proc/net/tcp': tcp, '/proc/net/tcp6': tcp6}[arguments[2]]
        if arguments[1] == 'cmd':
            return listing if listing is not None else f'package:{PACKAGE} uid:{UID}\n'
        raise AssertionError(f'unexpected adb call: {arguments}')

    run.calls = calls
    return run


class AndroidListenerCheckTests(unittest.TestCase):
    def test_addresses_are_decoded_from_little_endian_words(self):
        self.assertEqual(listeners.decode_address('0100007F', socket.AF_INET), '127.0.0.1')
        self.assertEqual(listeners.decode_address('00000000', socket.AF_INET), '0.0.0.0')
        self.assertEqual(
            listeners.decode_address('00000000000000000000000001000000', socket.AF_INET6), '::1')
        self.assertEqual(
            listeners.decode_address('00000000000000000000000000000000', socket.AF_INET6), '::')

    def test_an_idle_app_with_only_outbound_sockets_passes(self):
        run = runner(tcp=LIVE_TCP, tcp6=HEADER)
        listeners.check(PACKAGE, run, FIXTURE_PORT)
        self.assertIn(('shell', 'cat', '/proc/net/tcp'), run.calls)
        self.assertIn(('shell', 'cat', '/proc/net/tcp6'), run.calls)

    def test_the_reversed_fixture_port_proves_the_tables_were_read(self):
        # An attribution filter that matched nothing would pass for the wrong
        # reason, so a missing control row is a failure, not a quiet pass.
        with self.assertRaisesRegex(AssertionError, 'would prove nothing'):
            listeners.check(PACKAGE, runner(tcp=HEADER, tcp6=HEADER), FIXTURE_PORT)
        # The control row has to belong to somebody else, or the app is the one
        # serving the fixture.
        ours = runner(tcp='\n'.join([HEADER, row(0, '0100007F:2328', '0A', UID)]))
        with self.assertRaisesRegex(AssertionError, r'idle .* owns TCP listeners'):
            listeners.check(PACKAGE, ours, FIXTURE_PORT)

    def test_a_loopback_listener_still_fails_an_idle_app(self):
        tcp = '\n'.join([HEADER, row(0, '0100007F:2328', '0A', ADB_UID),
                         row(1, '0100007F:13B5', '0A', UID)])
        with self.assertRaisesRegex(AssertionError, r'idle .* owns TCP listeners.*127\.0\.0\.1:5045'):
            listeners.check(PACKAGE, runner(tcp=tcp), FIXTURE_PORT)

    def test_a_routable_listener_is_named_as_routable(self):
        tcp = '\n'.join([HEADER, row(0, '0100007F:2328', '0A', ADB_UID),
                         row(1, '00000000:13B5', '0A', UID)])
        with self.assertRaisesRegex(AssertionError, r'routable address.*0\.0\.0\.0:5045'):
            listeners.check(PACKAGE, runner(tcp=tcp), FIXTURE_PORT)

    def test_ipv6_listeners_are_attributed_the_same_way(self):
        loopback = runner(tcp=HEADER, tcp6='\n'.join([
            HEADER, row(0, '00000000000000000000000001000000:13B5', '0A', UID)]))
        with self.assertRaisesRegex(AssertionError, r'idle .* owns TCP listeners.*::1:5045'):
            listeners.check(PACKAGE, loopback)
        any_address = runner(tcp=HEADER, tcp6='\n'.join([
            HEADER, row(0, '00000000000000000000000000000000:13B5', '0A', UID)]))
        with self.assertRaisesRegex(AssertionError, r'routable address.*:::5045'):
            listeners.check(PACKAGE, any_address)

    def test_the_uid_comes_from_the_package_manager(self):
        self.assertEqual(listeners.application_uid(PACKAGE, runner()), UID)
        # A package the device does not list has no UID to attribute sockets to,
        # and guessing one would silently watch somebody else's sockets.
        with self.assertRaisesRegex(AssertionError, 'reports no UID'):
            listeners.application_uid('com.example.missing',
                                      runner(listing='package:com.example.other uid:10999\n'))

    def test_a_similar_package_name_is_not_the_installed_app(self):
        # `package:com.fairuniversal.sshboss.debug uid:...` must not be read as
        # this package, or the check would watch the wrong UID's sockets.
        run = runner(listing=f'package:{PACKAGE}.debug uid:10999\n',
                     tcp='\n'.join([HEADER, row(0, '00000000:13B5', '0A', 10999)]))
        with self.assertRaisesRegex(AssertionError, 'reports no UID'):
            listeners.check(PACKAGE, run)


if __name__ == '__main__':
    unittest.main()
