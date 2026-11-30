#!/usr/bin/env python3
"""Check the packaged Android app owns no listening TCP socket while it is idle.

The desktop contract is exactly one authenticated loopback activation listener.
The Android app has no activation socket at all - its IPC is the in-process
Tauri bridge - so an idle packaged app must own no TCP listener whatsoever: a
listener on a phone is a listener on every Wi-Fi and mobile network the device
joins, and nothing in this application is meant to be reachable from them.

`/proc/<pid>/fd` cannot be read across UIDs on a device, so listeners are
attributed through the UID column of `/proc/net/tcp` and `/proc/net/tcp6`. That
UID is the one the Rust service and the WebView share in the application's main
process; the WebView's sandboxed renderers run under isolated UIDs that Android
denies the INTERNET permission, so they cannot own a socket at all. The debug
WebView's remote-inspection socket - the channel the smoke test itself drives -
is a Unix socket and is not part of this contract.

This is a statement about the idle surface, not a claim that the application
never listens: active FTP (PORT/EPRT) binds the interface it talks to the server
from for the length of one data transfer, and a tunnel or port forward binds
loopback. Both are choices the user made rather than defaults, and neither is
running while this check runs.

An attribution filter that matched nothing would pass for the wrong reason, so
`--foreign-listener` names a port the harness reversed through adb: adbd has to
appear listening on it, and it has to appear as somebody else. Without that row
the tables this check read prove nothing, and it says so.

What another process holding the same UID could reach is out of scope here, as
it is for the desktop listener checks.
"""
import argparse
import socket
import subprocess
import sys

LISTEN_STATE = '0A'
LOOPBACK = {'127.0.0.1', '::1'}


def decode_address(hex_address, family):
    """`/proc/net/tcp*` writes each address as little-endian 32-bit words."""
    raw = bytes.fromhex(hex_address)
    raw = b''.join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return socket.inet_ntop(family, raw)


def parse_listening_rows(table_text, family):
    """Every listening socket in one table, as (address, port, uid)."""
    rows = []
    for line in table_text.splitlines():
        fields = line.split()
        if len(fields) < 10 or not fields[0].endswith(':'):
            continue                      # the header, or a line this cannot read
        if fields[3] != LISTEN_STATE:
            continue
        address_hex, port_hex = fields[1].split(':')
        rows.append((decode_address(address_hex, family), int(port_hex, 16), int(fields[7])))
    return rows


def application_uid(package, run):
    """The UID the package manager assigned the installed application."""
    listing = run(['shell', 'cmd', 'package', 'list', 'packages', '-U'])
    for line in listing.splitlines():
        line = line.strip().replace('\r', '')
        if line.startswith(f'package:{package} ') and 'uid:' in line:
            return int(line.rsplit('uid:', 1)[1])
    raise AssertionError(f'the device reports no UID for {package}: {listing.strip()[:200]}')


def check(package, run, foreign_listener=None):
    """Assert the installed application listens on nothing, loopback included."""
    uid = application_uid(package, run)
    rows = []
    for filename, family in [('tcp', socket.AF_INET), ('tcp6', socket.AF_INET6)]:
        table = run(['shell', 'cat', f'/proc/net/{filename}'])
        rows.extend((filename, address, port, owner)
                    for address, port, owner in parse_listening_rows(table, family))
    ours = [row for row in rows if row[3] == uid]

    def describe(entries):
        return ', '.join(f'{address}:{port} [{table}]' for table, address, port, _ in entries)

    routable = [row for row in ours if row[1] not in LOOPBACK]
    if routable:
        raise AssertionError(f'{package} (uid {uid}) listens on a routable address: {describe(routable)}')
    if ours:
        raise AssertionError(f'an idle {package} (uid {uid}) owns TCP listeners: {describe(ours)}')

    control = ''
    if foreign_listener is not None:
        foreign = [row for row in rows if row[2] == int(foreign_listener)]
        if not foreign:
            raise AssertionError(
                f'the port {foreign_listener} this harness reversed through adb is not among the '
                f'{len(rows)} listening sockets read from the device, so an empty result here '
                f'would prove nothing')
        control = f'; the reversed fixture port {foreign_listener} belongs to uid {foreign[0][3]}'
    print(f'Packaged Android app (uid {uid}) owns no TCP listener, loopback or routable{control}')


def adb_runner(prefix):
    def run(arguments):
        return subprocess.run([*prefix, *arguments], check=True,
                              capture_output=True, text=True, timeout=60).stdout
    return run


def main():
    parser = argparse.ArgumentParser(description='Check the packaged Android app listens on nothing')
    parser.add_argument('package', help='the installed application ID')
    parser.add_argument('--foreign-listener', type=int,
                        help='a port the harness reversed through adb, used to prove the '
                             'tables were read and attributed to somebody else')
    parser.add_argument('--adb', action='append', default=[],
                        help='adb prefix argument, repeated (e.g. --adb -s --adb emulator-5554)')
    args = parser.parse_args()
    try:
        check(args.package, adb_runner(['adb', *args.adb]), args.foreign_listener)
    except subprocess.CalledProcessError as error:
        raise SystemExit(f'adb failed: {error.stderr.strip() or error}') from error


if __name__ == '__main__':
    sys.exit(main())
