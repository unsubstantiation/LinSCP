#!/usr/bin/env python3
"""Check the idle Linux GUI exposes only its authenticated activation socket.

This is a smoke check, not an IPC isolation or same-user security proof. Run it
against a disposable GUI process with its own configuration directory.

What it audits is the application's *process tree*, not one pid. A listener a
helper opened - a viewer the window spawned, a tunnel it started for a transfer -
is reachable from the network exactly like the window's own, and a check that
reads one pid's descriptors cannot see it. Until this walked the tree, that was
the whole gap: `security.gui-api-token` said so in as many words.

The rule the tree is held to is deliberately narrower than the window's own:
the window itself may own exactly one listener and it must be the authenticated
loopback activation socket, while a descendant may own listeners only on the
loopback interface. A helper reachable from another host is what a phone or a
desktop application must never have.
"""
import argparse
import os
from pathlib import Path
import socket
import stat
import time


def listening_tcp_sockets(pid, proc_root='/proc'):
    """Return (address, port, inode) for TCP listeners owned by this process."""
    proc = Path(proc_root) / str(pid)
    inodes = set()
    try:
        fds = list((proc / 'fd').iterdir())
    except (FileNotFoundError, PermissionError):
        return set()
    for fd in fds:
        try:
            target = os.readlink(fd)
        except FileNotFoundError:  # The process may close unrelated fds concurrently.
            continue
        if target.startswith('socket:[') and target.endswith(']'):
            inodes.add(target[8:-1])
    listeners = set()
    for filename, family in [('tcp', socket.AF_INET), ('tcp6', socket.AF_INET6)]:
        table = proc / 'net' / filename
        if not table.exists():
            continue
        for line in table.read_text(encoding='utf-8').splitlines()[1:]:
            fields = line.split()
            if fields[3] != '0A' or fields[9] not in inodes:
                continue
            addr_hex, port_hex = fields[1].split(':')
            raw = bytes.fromhex(addr_hex)
            # Linux /proc writes each address as little-endian 32-bit words.
            raw = b''.join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
            listeners.add((socket.inet_ntop(family, raw), int(port_hex, 16), fields[9]))
    return listeners


def children_of(pid, proc_root='/proc'):
    """The process's live children, read from the kernel rather than guessed.

    `/proc/<pid>/task/<tid>/children` is the list the kernel keeps for exactly
    this question; a child that exits between the listing and the next read is
    simply gone, which is why every reader below tolerates a missing directory.
    """
    found = set()
    tasks = Path(proc_root) / str(pid) / 'task'
    try:
        tids = list(tasks.iterdir())
    except (FileNotFoundError, PermissionError):
        return found
    for task in tids:
        try:
            text = (task / 'children').read_text(encoding='utf-8')
        except (FileNotFoundError, PermissionError):
            continue
        for number in text.split():
            if number.isdigit():
                found.add(int(number))
    return found


def process_tree(pid, proc_root='/proc'):
    """Every live descendant of `pid`, breadth first, without revisiting one."""
    seen = set()
    queue = list(children_of(pid, proc_root))
    while queue:
        current = queue.pop(0)
        if current in seen or current == pid:
            continue
        seen.add(current)
        queue.extend(children_of(current, proc_root) - seen)
    return seen


def loopback(address):
    return address in ('127.0.0.1', '::1')


def tree_listeners(pid, proc_root='/proc'):
    """Listeners owned by descendants, as (pid, address, port)."""
    found = []
    for child in sorted(process_tree(pid, proc_root)):
        for address, port, _inode in sorted(listening_tcp_sockets(child, proc_root)):
            found.append((child, address, port))
    return found


def audit_tree(pid, proc_root='/proc'):
    """Enforce the loopback rule on the tree and return what was seen.

    A descendant may hold listeners on the loopback interface; anything else is
    reachable from another host through a process the user never thinks of as a
    server. The window's own listener is not re-checked here - `check` holds it
    to the stricter rule that it is exactly the activation socket.
    """
    found = tree_listeners(pid, proc_root)
    for child, where, number in found:
        if not loopback(where):
            raise AssertionError(
                f'a descendant of the GUI (pid {child}) listens on {where}:{number}, '
                'which is reachable from another host')
    return sorted(process_tree(pid, proc_root)), found


def assert_no_reply(port, request):
    with socket.create_connection(('127.0.0.1', port), timeout=3) as connection:
        connection.settimeout(3)
        connection.sendall(request)
        connection.shutdown(socket.SHUT_WR)
        try:
            response = connection.recv(1024)
        except ConnectionResetError:
            response = b''
        except socket.timeout:
            # Silence is the contract, and a caller that keeps the connection open
            # without answering is still silent. Without this, an application that
            # held the request instead of closing it crashed the check with a
            # TimeoutError rather than passing it - which is what a fake window
            # that accepts and says nothing did the first time this was run
            # against a real socket.
            response = b''
        if response:
            raise AssertionError('unexpected response to unauthenticated request')


def check(pid, config_dir, proc_root='/proc', watch_seconds=0, sleep=time.sleep):
    endpoint = Path(config_dir) / '.instance-ipc'
    mode = stat.S_IMODE(endpoint.stat().st_mode)
    if mode & 0o077:
        raise AssertionError(f'activation record has non-private permissions: {mode:o}')
    address, token = endpoint.read_text(encoding='utf-8').split()
    if not address.startswith('127.0.0.1:') or len(token) != 64:
        raise AssertionError('unexpected activation record')
    port = int(address.rsplit(':', 1)[1])
    listeners = listening_tcp_sockets(pid, proc_root)
    if len(listeners) != 1 or {(ip, number) for ip, number, _ in listeners} != {('127.0.0.1', port)}:
        raise AssertionError(f'unexpected GUI TCP listeners: {listeners}')
    assert_no_reply(port, b'GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n')
    wrong_token = ('1' if token[0] == '0' else '0') + token[1:]
    assert_no_reply(port, b'ACTIVATE ' + wrong_token.encode('ascii') + b'\n')

    # The tree is audited at least once even when no watch was asked for: a
    # helper that was already listening is the failure this exists to find.
    samples = 1 + max(0, int(round(watch_seconds * 2)))
    seen = []
    tree = []
    for index in range(samples):
        if index:
            sleep(0.5)
        tree, found = audit_tree(pid, proc_root)
        for entry in found:
            if entry not in seen:
                seen.append(entry)
    report = ', '.join(f'{child} on {where}:{number}' for child, where, number in seen)
    print('GUI has only the private loopback activation listener; unauthenticated HTTP and activation were refused')
    print(f'audited {len(tree)} descendant(s) over {samples} sample(s)'
          + (f'; loopback listeners seen: {report}' if report else '; none of them listens on anything'))
    return tree, seen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('pid', type=int)
    parser.add_argument('config_dir')
    parser.add_argument('--watch', type=float, default=0,
                        help='seconds to keep sampling the process tree for a listener that appears later')
    parser.add_argument('--proc-root', default='/proc', help=argparse.SUPPRESS)
    args = parser.parse_args()
    check(args.pid, args.config_dir, proc_root=args.proc_root, watch_seconds=args.watch)


if __name__ == '__main__':
    main()
