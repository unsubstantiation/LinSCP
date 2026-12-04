/**
 * The line a terminal window shows while a transfer is running.
 *
 * Upstream drew a percentage line in the terminal its CLI ran in. This product
 * has no CLI and no terminal to draw one in, but it does have an embedded
 * terminal, and a user watching a long upload should not have to leave it to see
 * whether the transfer is moving. So the terminal window owns a status strip
 * above the canvas and asks this module what to put in it.
 *
 * Three deliberate decisions:
 *
 * 1. It never touches the screen. Injecting text into the emulated grid would
 *    overwrite cells the remote shell owns - through a progress line the shell
 *    would corrupt its own cursor addressing, and the next repaint would put the
 *    line back in the wrong place. The strip is a separate element beside the
 *    canvas, so a repaint and a progress update cannot disagree.
 * 2. It reports only what the queue already knows. No estimate is invented from
 *    elapsed time; the numbers are the ones the transfer queue renders.
 * 3. The text carries no words. Arrows and units read the same in every locale,
 *    so a language that has not been written yet still gets an honest line
 *    instead of an English fragment.
 */

import { formatBytes } from '../components/monitor.js';

/** One row of the transfer queue, as the service reports it. */
export interface TransferProgressRow {
  status?: string;
  direction?: string;
  label?: string;
  detail?: string;
  percent?: number;
  bytes_done?: number;
  bytes_total?: number;
  speed_bps?: number;
}

const RUNNING = 'Running';

function isRunning(row: TransferProgressRow): boolean {
  return row.status === RUNNING;
}

/**
 * One line for the running transfers, or `null` when nothing is running.
 *
 * `↓ photo.jpg 62% 3.1/5.0 MiB 1.2 MiB/s +2` reads as: a download, its name,
 * how far it has got, how much of what total, the current rate, and how many
 * other transfers are running or queued behind it.
 */
export function transferStatusLine(rows: readonly TransferProgressRow[]): string | null {
  const running = rows.filter(isRunning);
  if (running.length === 0) return null;
  const row = running[0];
  if (!row) return null;
  const active = running.length + rows.filter((other) => other.status === 'Queued').length;
  const arrow = row.direction && row.direction.startsWith('download') ? '↓' : '↑';
  const name = (row.label && row.label.trim()) || (row.detail && row.detail.trim()) || '';
  const parts: string[] = [arrow];
  if (name) parts.push(name);
  const done = Number.isFinite(row.bytes_done) ? (row.bytes_done as number) : 0;
  const total = Number.isFinite(row.bytes_total) ? (row.bytes_total as number) : 0;
  const percent = Number.isFinite(row.percent) ? (row.percent as number) : null;
  if (percent !== null) {
    parts.push(`${Math.max(0, Math.min(100, Math.round(percent)))}%`);
  }
  if (total > 0) {
    parts.push(`${formatBytes(done)}/${formatBytes(total)}`);
  } else if (done > 0) {
    parts.push(formatBytes(done));
  }
  if (Number.isFinite(row.speed_bps) && (row.speed_bps as number) > 0) {
    parts.push(`${formatBytes(row.speed_bps as number)}/s`);
  }
  const behind = active - 1;
  if (behind > 0) parts.push(`+${behind}`);
  return parts.join(' ');
}
