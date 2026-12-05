import assert from 'node:assert/strict';
import test from 'node:test';

import { transferStatusLine } from '../dist/sshboss-core.mjs';

/**
 * The terminal's transfer line is arithmetic over what the queue already
 * reports, so these cases pin the reading of those numbers rather than any
 * pixels: which row is shown, what a missing total means, and when there is
 * nothing to say at all.
 */

test('nothing running means no line, so the strip stays hidden', () => {
  assert.equal(transferStatusLine([]), null);
  assert.equal(transferStatusLine([{ status: 'Queued', label: 'a.bin' }]), null);
  assert.equal(transferStatusLine([{ status: 'Completed', label: 'a.bin' }]), null);
  assert.equal(transferStatusLine([{ status: 'Failed', label: 'a.bin' }]), null);
});

test('a running upload reads as arrow, name, percent, sizes and rate', () => {
  const line = transferStatusLine([
    {
      status: 'Running',
      direction: 'upload',
      label: 'photo.jpg',
      percent: 62.4,
      bytes_done: 3.1 * 1024 * 1024,
      bytes_total: 5 * 1024 * 1024,
      speed_bps: 1.2 * 1024 * 1024,
    },
  ]);
  assert.equal(line, '↑ photo.jpg 62% 3.1 MiB/5.0 MiB 1.2 MiB/s');
});

test('a download points the other way', () => {
  const line = transferStatusLine([
    { status: 'Running', direction: 'download', label: 'log.txt', percent: 100, bytes_total: 2048 },
  ]);
  assert.equal(line, '↓ log.txt 100% 0 B/2.0 KiB');
});

test('an unknown total reports what has arrived rather than a fake percentage', () => {
  const line = transferStatusLine([
    { status: 'Running', direction: 'upload', label: 'stdin.bin', bytes_done: 4096 },
  ]);
  assert.equal(line, '↑ stdin.bin 4.0 KiB');
});

test('transfers behind the shown one are counted, running and queued alike', () => {
  const line = transferStatusLine([
    { status: 'Running', direction: 'upload', label: 'one.bin', percent: 10, bytes_done: 102, bytes_total: 1024 },
    { status: 'Running', direction: 'upload', label: 'two.bin', percent: 20, bytes_total: 1024 },
    { status: 'Queued', direction: 'upload', label: 'three.bin' },
  ]);
  assert.equal(line, '↑ one.bin 10% 102 B/1.0 KiB +2');
});

test('a row without a label falls back to the queue detail, then to the arrow alone', () => {
  assert.equal(
    transferStatusLine([{ status: 'Running', direction: 'upload', detail: '/a → /b', percent: 0, bytes_total: 10 }]),
    '↑ /a → /b 0% 0 B/10 B',
  );
  assert.equal(transferStatusLine([{ status: 'Running' }]), '↑');
});
