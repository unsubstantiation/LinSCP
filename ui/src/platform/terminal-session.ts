/**
 * One terminal window: the model's frames in, the shell's bytes out.
 *
 * A desktop terminal opens in its own OS window (see
 * `sshboss_open_terminal_window`), which is what makes it alt-tabbable and lets
 * it sit beside the file panes. Android has no OS windows to open, so the same
 * session runs inside the page there. The window is therefore not part of the
 * terminal: it is one of two places this session can be mounted.
 *
 * The session is also where input is encoded. Every key has to become the byte
 * sequence a terminal on the other end of an SSH channel expects, and that
 * depends on modes the *model* tracks (`app_cursor`, `bracketed_paste`). Asking
 * the model for them - rather than assuming a mode - is what keeps arrows
 * working in `vi` and paste working in `less`.
 */

import type { TransportClient } from '../transport/client.js';
import { readNativeClipboardText, writeNativeClipboardText } from '../transport/index.js';
import type { TerminalFrame, TerminalModes } from './terminal.js';
import { TerminalRenderer } from './terminal.js';
import { TerminalInput } from './terminal-input.js';

/** One cell of the visible screen, counted from the top-left of the viewport. */
export interface Cell {
  row: number;
  column: number;
}

/** The keyboard state a key press needs to become bytes. */
export interface KeyEventLike {
  key: string;
  code?: string;
  ctrlKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  metaKey?: boolean;
  isComposing?: boolean;
  getModifierState?: (keyArg: string) => boolean;
  preventDefault?: () => void;
}

const LEGACY_KEY_NAMES: Record<string, string> = {
  Subtract: '-',
  Add: '+',
  Multiply: '*',
  Divide: '/',
  Decimal: '.',
  Spacebar: ' ',
  Esc: 'Escape',
  Del: 'Delete',
  Ins: 'Insert',
  Up: 'ArrowUp',
  Down: 'ArrowDown',
  Left: 'ArrowLeft',
  Right: 'ArrowRight',
};

/** Normalizes legacy WebView and numpad `KeyboardEvent.key` values to standard names. */
export function normalizeKeyName(key: string): string {
  if (typeof key !== 'string') {
    return '';
  }
  return LEGACY_KEY_NAMES[key] ?? key;
}

/**
 * True when a key press represents an international `AltGr` (`AltGraph` /
 * `ISO_Level3_Shift`) printable character rather than a terminal `Ctrl+Alt` chord.
 */
export function isAltGraphKey(event: KeyEventLike): boolean {
  if (typeof event.getModifierState === 'function' && event.getModifierState('AltGraph')) {
    return true;
  }
  // Windows keyboard layouts and remote-desktop bridges often report AltGr as
  // Ctrl+Alt without Shift for third-level symbols (`@`, `{`, `|`, `}`, `~`, `€`, ...).
  if (event.ctrlKey === true && event.altKey === true && !event.metaKey && !event.shiftKey) {
    const ch = normalizeKeyName(event.key);
    if ([...ch].length === 1) {
      const cp = ch.codePointAt(0) ?? 0;
      if (cp > 0x7f || ch === '@' || ch === '{' || ch === '|' || ch === '}' || ch === '~') {
        return true;
      }
    }
  }
  return false;
}

/**
 * Encodes one key press as the bytes a terminal sends.
 *
 * Returns `null` for a key the terminal does not send anything for (a bare
 * modifier, an IME composition event, or an OS/browser shortcut the host keeps).
 *
 * `applicationCursor` switches the unmodified arrow and Home/End sequences,
 * which is the difference between working and broken arrow keys inside `vi`,
 * `less` and any other full-screen program; xterm modifier parameters handle
 * Shift/Alt/Ctrl combinations such as `Ctrl+ArrowLeft` word jumps.
 */
export function encodeKey(event: KeyEventLike, applicationCursor: boolean): string | null {
  if (event.isComposing) {
    return null;
  }
  const key = normalizeKeyName(event.key);
  const ctrl = event.ctrlKey === true;
  const alt = event.altKey === true;
  const shift = event.shiftKey === true;
  const meta = event.metaKey === true;

  if (meta && !ctrl && !alt) {
    return null;
  }

  // International AltGr third-level symbols (`@`, `|`, `\`, `[`, `]`, `{`, `}`, `~`, `€`, ...)
  // arrive with AltGraph and/or Ctrl+Alt set on Windows/XWayland; pass the UTF-8 character directly.
  if (isAltGraphKey(event) && [...key].length === 1) {
    return key;
  }

  // Ctrl+letter and standard xterm Ctrl+symbol chords become ASCII control codes.
  if (ctrl && [...key].length === 1) {
    const code = key.toUpperCase().charCodeAt(0);
    if (key === ' ' || key === '@' || key === '2' || key === '`') {
      return alt ? '\x1b\x00' : '\x00';
    }
    if (code >= 0x40 && code <= 0x5f) {
      const control = String.fromCharCode(code - 0x40);
      return alt ? `\x1b${control}` : control;
    }
    if (key === '/' || key === '-' || key === '7') {
      return alt ? '\x1b\x1f' : '\x1f';
    }
    if (key === '?' || key === '8') {
      return alt ? '\x1b\x7f' : '\x7f';
    }
    if (key === '3') {
      return alt ? '\x1b\x1b' : '\x1b';
    }
    if (key === '4') {
      return alt ? '\x1b\x1c' : '\x1c';
    }
    if (key === '5') {
      return alt ? '\x1b\x1d' : '\x1d';
    }
    if (key === '6' || key === '~') {
      return alt ? '\x1b\x1e' : '\x1e';
    }
    return null;
  }

  const cursor = applicationCursor;
  const mod = 1 + (shift ? 1 : 0) + (alt ? 2 : 0) + (ctrl ? 4 : 0);
  const csiCursor = (letter: string): string =>
    mod > 1 ? `\x1b[1;${mod}${letter}` : (cursor ? `\x1bO${letter}` : `\x1b[${letter}`);
  const csiTilde = (code: number): string =>
    mod > 1 ? `\x1b[${code};${mod}~` : `\x1b[${code}~`;
  const ss3Function = (letter: string, tildeCode: number): string =>
    mod > 1 ? `\x1b[1;${mod}${letter}` : (cursor ? `\x1bO${letter}` : `\x1b[${tildeCode}~`);

  switch (key) {
    case 'Enter':
      return alt ? '\x1b\r' : '\r';
    case 'Tab':
      if (ctrl) return null;
      return shift ? '\x1b[Z' : (alt ? '\x1b\t' : '\t');
    case 'Backspace':
      if (ctrl) return alt ? '\x1b\x08' : '\x08';
      return alt ? '\x1b\x7f' : '\x7f';
    case 'Escape':
      return alt ? '\x1b\x1b' : '\x1b';
    case 'ArrowUp':
      return csiCursor('A');
    case 'ArrowDown':
      return csiCursor('B');
    case 'ArrowRight':
      return csiCursor('C');
    case 'ArrowLeft':
      return csiCursor('D');
    case 'Home':
      return csiCursor('H');
    case 'End':
      return csiCursor('F');
    case 'Insert':
      return csiTilde(2);
    case 'Delete':
      return csiTilde(3);
    case 'PageUp':
      return csiTilde(5);
    case 'PageDown':
      return csiTilde(6);
    case 'F1':
      return ss3Function('P', 11);
    case 'F2':
      return ss3Function('Q', 12);
    case 'F3':
      return ss3Function('R', 13);
    case 'F4':
      return ss3Function('S', 14);
    case 'F5':
      return csiTilde(15);
    case 'F6':
      return csiTilde(17);
    case 'F7':
      return csiTilde(18);
    case 'F8':
      return csiTilde(19);
    case 'F9':
      return csiTilde(20);
    case 'F10':
      return csiTilde(21);
    case 'F11':
      return csiTilde(23);
    case 'F12':
      return csiTilde(24);
    default:
      break;
  }
  // A single printable character is the caller's to send, so the shift and
  // dead-key handling of the platform's own input method is not bypassed here.
  if (!ctrl && !meta && [...key].length === 1) {
    return alt ? `\x1b${key}` : key;
  }
  return null;
}

/** The bytes a paste sends, honouring the model's bracketed-paste mode. */
export function encodePaste(text: string, bracketedPaste: boolean): string {
  // A pasted newline is a line feed to the shell, not a carriage return; a
  // paste full of CRs runs every line as if Enter was pressed, which is exactly
  // the "pasted a script and it executed" surprise bracketed paste exists to
  // avoid.
  const normalized = text.replace(/\r\n?/g, '\n');
  return bracketedPaste ? `\x1b[200~${normalized}\x1b[201~` : normalized;
}

/** UTF-8 bytes of a string, base64 encoded for the transport. */
export function encodeInput(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/**
 * The punctuation that ends a word for a double-click selection.
 *
 * Whitespace plus the brackets, quotes and shell metacharacters that group or
 * end an argument. Dots, slashes, dashes, colons and `@` are deliberately not
 * here, so a double-click takes a whole path, URL or address - which is what a
 * double-click in a terminal is usually for.
 */
const WORD_SEPARATORS = new Set([
  '"', "'", '(', ')', '[', ']', '{', '}', '<', '>', '|', '`', ',', ';',
  '*', '?', '^', '$', '&', '=', '+', '~', '!', '%', '\\',
]);

/** True for a character a double-click selection stops at. */
function isWordSeparator(character: string): boolean {
  return /\s/.test(character) || WORD_SEPARATORS.has(character);
}

export interface TerminalSessionOptions {
  transport: TransportClient;
  terminal: string;
  /** Where the canvas goes. Its size decides the grid. */
  container: HTMLElement;
  /** Initial terminal font size in CSS pixels. */
  fontSize?: number;
  /** Poll interval in milliseconds; the old page used 120. */
  pollInterval?: number;
  /** Called when the session ends, with the reason if the backend gave one. */
  onEnded?: (reason: string | null) => void;
  /** Called on the first frame and whenever the window title changes. */
  onTitle?: (title: string | null) => void;
  /** Called when a repaint actually happened, so a test can count frames. */
  onFrame?: (frame: TerminalFrame) => void;
  /**
   * Attach a keyboard to the canvas.
   *
   * A canvas cannot raise a soft keyboard, so on a touch host this is the
   * difference between a terminal that can be typed into and a picture of one.
   * It is off by default only so a host that already has a keyboard - a test, a
   * window that only mirrors a shell - does not get a stray hidden textarea.
   *
   * It also brings the touch gestures with it, because the hosts that need a
   * soft keyboard are the hosts fingers are used on. The mouse is heard
   * everywhere: a desktop drags to select, and on a touch host the emulated
   * mouse events a finger also fires are recognised and ignored, so one
   * gesture never runs twice.
   */
  keyboard?: boolean;
  /** Called whenever the grid the window can show changes. */
  onResize?: (grid: { columns: number; lines: number }) => void;
  /** Called when the cursor mode changes, for the extra-keys row's arrows. */
  onModes?: (modes: TerminalModes) => void;
  /** Called when a selection - a long press or a mouse drag - opens or closes. */
  onSelection?: (open: boolean) => void;
  /** Clipboard access can be denied by the host. */
  onClipboardError?: () => void;
}

interface FrameReply {
  success?: boolean;
  dirty?: boolean;
  alive?: boolean;
  error?: string | null;
  frame?: TerminalFrame;
}

/**
 * Drives one terminal: polls the model's frames, paints them, and sends input.
 *
 * Frames are polled rather than pushed because the terminal already had a
 * polled byte path and a poll is what a slow (SSH) sink can absorb: a window
 * that fell behind asks for the *current* screen, not a queue of every
 * intermediate one. Every painted frame therefore costs one request and no
 * backlog.
 */
export class TerminalSession {
  private readonly transport: TransportClient;
  private readonly container: HTMLElement;
  private readonly pollInterval: number;
  private readonly onEnded?: TerminalSessionOptions['onEnded'];
  private readonly onTitle?: TerminalSessionOptions['onTitle'];
  private readonly onFrame?: TerminalSessionOptions['onFrame'];
  private readonly onResize?: TerminalSessionOptions['onResize'];
  private readonly onModes?: TerminalSessionOptions['onModes'];
  private readonly onSelection?: TerminalSessionOptions['onSelection'];
  private readonly onClipboardError?: TerminalSessionOptions['onClipboardError'];
  private selectionQueue: Promise<void> = Promise.resolve();
  public readonly terminal: string;
  private readonly renderer: TerminalRenderer;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;
  /** Serialises input and resize requests so an old grid cannot overtake a new one. */
  private inputQueue: Promise<unknown> = Promise.resolve();
  private backendClosed = false;
  private lastTitle: string | null = null;
  private pollFailures = 0;
  private transientPollFailures = 0;
  private refreshInFlight = false;
  private refreshQueued = false;
  private grid: { columns: number; lines: number };
  /** The keyboard attachment, when the host asked for one. */
  private keyboard: TerminalInput | null = null;
  /** The canvas, kept so every gesture listener can be removed again. */
  private canvas: HTMLCanvasElement | null = null;
  /** The document the mouse drag listeners are on, for the same removal. */
  private eventDoc: Document | null = null;
  /** Where a one-finger drag started, how far it travelled, and which selection end is anchored. */
  private drag: {
    x: number;
    y: number;
    lines: number;
    selecting: boolean;
    moved: boolean;
    start: Cell;
    anchor: Cell;
  } | null = null;
  /** Suppresses the synthesized `click` after a selection, scroll, or dismiss gesture. */
  private suppressNextTap = false;
  /** Where a mouse drag anchored, and whether it has moved off that cell. */
  private mouseDrag: { anchor: Cell; moved: boolean } | null = null;
  /** The long-press timer; a press that lasts becomes a selection. */
  private longPress: ReturnType<typeof setTimeout> | null = null;
  /** True while the current gesture is selecting rather than scrolling. */
  private selecting = false;
  /** The cell the open selection started at, for whichever gesture opened it. */
  private selectionStart: Cell | null = null;
  /** The cell the selection currently ends at, while one is being dragged. */
  private selectionEnd: Cell | null = null;
  /** The last painted frame; word and line selections read their text from it. */
  private lastFrame: TerminalFrame | null = null;
  /** When a touch was last seen, so its emulated mouse events are ignored. */
  private lastTouch = 0;

  /**
   * How long a still finger becomes a selection.
   *
   * Long enough that a scroll which starts slowly does not become one, short
   * enough not to feel like the screen is ignoring the press. This is the
   * threshold the platform's own text views use.
   */
  public static readonly LONG_PRESS_MS = 450;

  /**
   * Maximum finger drift (in CSS pixels) tolerated while holding a long press.
   * High-DPI touchscreens report slight thumb movement during a stationary hold.
   */
  public static readonly TOUCH_SLOP_PX = 10;

  /**
   * Hit radius (in CSS pixels) around either end of an open selection so a
   * finger can grab and adjust either boundary without re-triggering long press.
   */
  public static readonly HANDLE_HIT_RADIUS_PX = 36;

  /**
   * How long after a touch its emulated mouse events are ignored.
   *
   * A browser replays a tap as `mousedown`/`mouseup`/`click` for pages that
   * only speak mouse, and this page speaks both: without the gap, a finger
   * that long-pressed a selection open would have its own echo clear it again.
   * The window is longer than any tap and shorter than a person switching from
   * a finger to a real mouse.
   */
  public static readonly TOUCH_MOUSE_GAP_MS = 800;

  /**
   * The modes of the last painted frame.
   *
   * Input encoding depends on them - arrows are two different sequences in
   * normal and application cursor mode, and a paste is wrapped only when the
   * program asked for it - so a key press has to be encoded against the modes
   * the screen is actually in, not against a guess.
   */
  private modes: TerminalModes = {
    alternate_screen: false,
    app_cursor: false,
    bracketed_paste: false,
    mouse_reporting: false,
    show_cursor: true,
  };

  constructor(options: TerminalSessionOptions) {
    this.transport = options.transport;
    this.container = options.container;
    this.terminal = options.terminal;
    this.pollInterval = options.pollInterval ?? 120;
    this.onEnded = options.onEnded;
    this.onTitle = options.onTitle;
    this.onFrame = options.onFrame;
    this.onResize = options.onResize;
    this.onModes = options.onModes;
    this.onSelection = options.onSelection;
    this.onClipboardError = options.onClipboardError;
    this.renderer = new TerminalRenderer({
      container: options.container,
      fontSize: options.fontSize,
      selectionHandles: Boolean(options.keyboard),
      onCellSize: (size) => {
        // The model answers a program that asks how large the text area is in
        // pixels, and only the renderer knows what a cell measures.
        if (this.grid) {
          const next = this.renderer.size();
          if (next.columns !== this.grid.columns || next.lines !== this.grid.lines) {
            this.onResize?.(next);
          }
          void this.resize({ ...next, width: size.width, height: size.height });
        }
      },
    });
    this.grid = this.renderer.size();
    const canvas = this.renderer.element;
    this.canvas = canvas;
    const doc = canvas.ownerDocument ?? null;
    this.eventDoc = doc;
    // The wheel belongs to every host, not only a touch one: a canvas has no
    // scrollbar, so without this a desktop window could never see its history.
    canvas.addEventListener('wheel', this.handleWheel, { passive: false });
    // A mouse selects text the way it does in every other terminal: press
    // anchors, drag extends, release copies. The move and release live on the
    // document so a drag that leaves the canvas still finishes where it began.
    canvas.addEventListener('mousedown', this.handleMouseDown);
    canvas.addEventListener('contextmenu', this.handleContextMenu);
    this.container.addEventListener?.('contextmenu', this.handleContainerContextMenu);
    doc?.addEventListener('mousemove', this.handleMouseMove);
    doc?.addEventListener('mouseup', this.handleMouseUp);
    if (options.keyboard) {
      this.keyboard = new TerminalInput({
        container: options.container,
        // Typed text goes to the shell exactly as typed: the input method has
        // already applied the person's language, so nothing is transformed
        // here. Latched Ctrl/Alt from the extra-keys row come through `write`.
        onData: (data) => this.write(data),
        onKey: (event) => this.handleTypedKey(event),
        onPaste: (text) => this.paste(text),
      });
      // A tap on the terminal is a tap into it: the canvas is not focusable, so
      // without this the soft keyboard never appears and there is nothing to
      // type into. Tapping again dismisses it, which is what every phone
      // terminal does.
      // `click`, not `pointerdown`: a scroll drag cancels its own click when it
      // calls `preventDefault` on the move, so dragging through history cannot
      // also dismiss the keyboard the person is using.
      canvas.addEventListener('click', this.handleTap);
      canvas.addEventListener('touchstart', this.handleTouchStart, { passive: true });
      canvas.addEventListener('touchmove', this.handleTouchMove, { passive: false });
      canvas.addEventListener('touchend', this.handleTouchEnd);
      canvas.addEventListener('touchcancel', this.handleTouchCancel);
    }
  }

  /** The keyboard attachment, when this session has one. */
  public get input(): TerminalInput | null {
    return this.keyboard;
  }

  /**
   * The painted surface.
   *
   * Exposed so a host can attach its own gestures to it - the touch shell does,
   * and a test that could not reach it could not check that a swipe scrolls
   * anything.
   */
  public get element(): HTMLCanvasElement {
    return this.renderer.element;
  }

  /** The grid the window can show, in cells. */
  public size(): { columns: number; lines: number } {
    return this.renderer.size();
  }

  /** Current terminal font size in CSS pixels. */
  public get textSize(): number {
    return this.renderer.textSize;
  }

  /** Change text size, remeasure cells and report the new grid to the PTY. */
  public changeTextSize(delta: number): number {
    return this.renderer.setTextSize(this.renderer.textSize + delta);
  }

  /** Moves DOM focus onto the terminal input attachment or canvas surface. */
  public focus(): void {
    if (this.stopped) {
      return;
    }
    if (this.keyboard) {
      this.keyboard.focus();
      return;
    }
    this.focusSurface();
  }

  private focusSurface(): void {
    const canvas = this.canvas;
    if (!canvas || typeof canvas.focus !== 'function') {
      return;
    }
    try {
      canvas.focus({ preventScroll: true });
    } catch {
      try { canvas.focus(); } catch { /* Ignore focus errors on detached surfaces. */ }
    }
  }

  /** Starts painting and polling. */
  public start(): void {
    this.watchViewport();
    if (!this.keyboard) {
      this.focusSurface();
    }
    // The PTY was opened at a requested size, which need not match this
    // window's actual measured grid. Send it before the first keystroke.
    const cell = this.renderer.cellSize();
    void this.resize({ columns: this.grid.columns, lines: this.grid.lines, width: cell.width, height: cell.height });
    this.poll();
  }

  /**
   * Re-measures the canvas when the part of the screen it occupies changes.
   *
   * On a phone the soft keyboard does not resize the layout viewport, it
   * shrinks the *visual* one, so a grid sized from `clientHeight` either hides
   * its bottom rows behind the keyboard or, worse, keeps claiming a size the
   * shell cannot show and the prompt ends up underneath the keys. Watching the
   * visual viewport is what makes the prompt stay above the keyboard.
   */
  private watchViewport(): void {
    if (this.stopped) {
      return;
    }
    const doc = this.renderer.element.ownerDocument;
    const view = doc?.defaultView as (Window & typeof globalThis) | null | undefined;
    this.viewport = view?.visualViewport ?? null;
    if (this.viewport) {
      this.viewport.addEventListener('resize', this.handleViewportChange);
    }
    this.windowView = view ?? null;
    this.windowView?.addEventListener('resize', this.handleViewportChange);
    this.windowView?.addEventListener('focus', this.handleWindowResume);
    this.windowView?.addEventListener('pageshow', this.handleWindowResume);
    this.visibilityDoc = doc ?? null;
    this.visibilityDoc?.addEventListener('visibilitychange', this.handleVisibilityChange);
    const ResizeObserverCtor = (view as unknown as { ResizeObserver?: typeof ResizeObserver } | null)?.ResizeObserver
      ?? (typeof ResizeObserver !== 'undefined' ? ResizeObserver : undefined);
    if (typeof ResizeObserverCtor === 'function') {
      try {
        const observer = new ResizeObserverCtor(() => this.handleViewportChange());
        observer.observe(this.container);
        this.resizeObserver = observer;
      } catch {
        this.resizeObserver = null;
      }
    }
  }

  private isDocumentHidden(): boolean {
    return this.visibilityDoc?.visibilityState === 'hidden';
  }

  private readonly handleVisibilityChange = (): void => {
    if (this.stopped) {
      return;
    }
    if (this.isDocumentHidden()) {
      // Stop background frame polling while another app owns the screen on
      // mobile: nobody can see the canvas, and aborted WebView IPC fetches
      // during backgrounding would otherwise look like a dead terminal.
      if (this.timer !== null) {
        clearTimeout(this.timer);
        this.timer = null;
      }
      return;
    }
    this.resumeFromBackground();
  };

  private readonly handleWindowResume = (): void => {
    if (this.stopped || this.isDocumentHidden()) {
      return;
    }
    this.resumeFromBackground();
  };

  private resumeFromBackground(): void {
    this.pollFailures = 0;
    this.transientPollFailures = 0;
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.handleViewportChange();
    void this.refresh();
  }

  private readonly handleViewportChange = (): void => {
    if (this.stopped || this.isDocumentHidden()) {
      return;
    }
    this.renderer.resizeBackingStore();
    const next = this.renderer.size();
    if (next.columns !== this.grid.columns || next.lines !== this.grid.lines) {
      this.grid = next;
      this.onResize?.(next);
      // The frame's own `takeResize` would also notice this, but only on the
      // next poll; sending it here is what makes the prompt stay visible while
      // the keyboard is still animating open.
      const cell = this.renderer.cellSize();
      void this.resize({ columns: next.columns, lines: next.lines, width: cell.width, height: cell.height });
    }
    this.renderer.repaint();
  };

  private viewport: VisualViewport | null = null;
  private windowView: Window | null = null;
  private visibilityDoc: Document | null = null;
  private resizeObserver: ResizeObserver | null = null;

  /** Stops polling and removes the canvas. The shell is told only by `close`. */
  public stop(): void {
    this.stopped = true;
    this.refreshQueued = false;
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.viewport?.removeEventListener('resize', this.handleViewportChange);
    this.viewport = null;
    this.windowView?.removeEventListener('resize', this.handleViewportChange);
    this.windowView?.removeEventListener('focus', this.handleWindowResume);
    this.windowView?.removeEventListener('pageshow', this.handleWindowResume);
    this.windowView = null;
    this.visibilityDoc?.removeEventListener('visibilitychange', this.handleVisibilityChange);
    this.visibilityDoc = null;
    // A long-press timer that outlived the session would open a selection on a
    // terminal that has already closed.
    this.cancelLongPress();
    this.selecting = false;
    this.selectionStart = null;
    this.selectionEnd = null;
    this.mouseDrag = null;
    this.lastFrame = null;
    this.detachKeyboard();
    this.renderer.destroy();
  }

  /**
   * Tears down the keyboard attachment and every gesture listener.
   *
   * Removing the textarea while it has focus is what tells the phone to put the
   * soft keyboard away; leaving it behind would leave a focused invisible
   * element holding the keyboard open over whatever the person opened next.
   * The mouse drag listeners live on the document, which outlives the canvas,
   * so a session that stopped mid-drag has to take them with it.
   */
  private detachKeyboard(): void {
    if (this.canvas) {
      this.canvas.removeEventListener('click', this.handleTap);
      this.canvas.removeEventListener('touchstart', this.handleTouchStart);
      this.canvas.removeEventListener('touchmove', this.handleTouchMove);
      this.canvas.removeEventListener('touchend', this.handleTouchEnd);
      this.canvas.removeEventListener('touchcancel', this.handleTouchCancel);
      this.canvas.removeEventListener('wheel', this.handleWheel);
      this.canvas.removeEventListener('mousedown', this.handleMouseDown);
      this.canvas.removeEventListener('contextmenu', this.handleContextMenu);
      this.canvas = null;
    }
    this.container.removeEventListener?.('contextmenu', this.handleContainerContextMenu);
    if (this.eventDoc) {
      this.eventDoc.removeEventListener('mousemove', this.handleMouseMove);
      this.eventDoc.removeEventListener('mouseup', this.handleMouseUp);
      this.eventDoc = null;
    }
    this.keyboard?.destroy();
    this.keyboard = null;
  }

  /** Tells the backend to close the shell and stops painting. */
  public async close(): Promise<void> {
    // `stop` is the whole teardown - timers, the keyboard, the canvas, the
    // viewport listener - and it used to be copied here. Two copies meant the
    // listeners added since the copy was made were left attached: a closed
    // terminal went on hearing taps.
    this.stop();
    if (!this.backendClosed) {
      this.backendClosed = true;
      try {
        await this.transport.post('/api/terminal/close', { terminal: this.terminal });
      } catch {
        // A shell that is already gone is the same outcome as closing it.
      }
    }
  }

  /** Reports a new grid size to the model and the remote PTY. */
  public async resize(next: { columns?: number; lines?: number; width?: number; height?: number }): Promise<void> {
    if (this.stopped) {
      return;
    }
    const columns = next.columns ?? this.grid.columns;
    const lines = next.lines ?? this.grid.lines;
    this.grid = { columns, lines };
    // An empty payload carries the size, exactly as the page's old handler
    // did: the endpoint already interprets "no data" as "resize only".
    const payload = {
      terminal: this.terminal,
      data: '',
      cols: columns,
      rows: lines,
      ...(next.width !== undefined ? { cell_width: next.width, cell_height: next.height } : {}),
    };
    this.inputQueue = this.inputQueue.then(() => {
      if (this.stopped) return;
      return this.transport.post('/api/terminal/input', payload);
    }).catch(() => {
      // A refused size is not fatal; a later resize can try again.
    });
    await this.inputQueue;
  }

  /** Sends bytes to the shell, in order, after any input already queued. */
  public write(text: string): void {
    if (!text || this.stopped) {
      return;
    }
    const data = encodeInput(text);
    // Capture the grid at enqueue time: a later resize must not make this
    // earlier write jump ahead to a size that is followed by an older resize.
    const { columns, lines } = this.grid;
    this.inputQueue = this.inputQueue
      .then(() => {
        if (this.stopped) {
          return;
        }
        return this.transport.post('/api/terminal/input', {
          terminal: this.terminal,
          data,
          cols: columns,
          rows: lines,
        });
      })
      .catch(() => {
        // A write the backend refused ends the session on the next poll, which
        // reports why; failing here as well would say it twice.
      });
  }

  /** The modes of the last painted frame. */
  public currentModes(): TerminalModes {
    return this.modes;
  }

  /**
   * Handles one key press and reports whether it was sent.
   *
   * `handleTypedKey` is the soft keyboard's path: an ordinary character must
   * come through the textarea's `input` event, not from here, or every letter
   * typed on a phone would be sent twice - once for the key press and once for
   * the text it produced.
   */
  public handleTypedKey(event: KeyEventLike): boolean {
    const normalized = normalizeKeyName(event.key);
    // A single printable character (including AltGr third-level symbols) is the
    // input event's job so it is never sent twice.
    if ([...normalized].length === 1 &&
        ((!event.ctrlKey && !event.altKey && !event.metaKey) || isAltGraphKey(event))) {
      return false;
    }
    return this.handleKey(event);
  }

  /** Handles one key press and reports whether it was sent. */
  public handleKey(event: KeyEventLike, modes?: { app_cursor: boolean; bracketed_paste: boolean }): boolean {
    if (event.isComposing) {
      return false;
    }
    const normalized = normalizeKeyName(event.key);
    const isCtrlPaste = event.ctrlKey && !event.altKey && !event.metaKey && !isAltGraphKey(event) && normalized.toLowerCase() === 'v';
    const isShiftInsertPaste = event.shiftKey && !event.ctrlKey && !event.altKey && !event.metaKey && normalized === 'Insert';
    if (isCtrlPaste || isShiftInsertPaste) {
      event.preventDefault?.();
      void this.pasteClipboard(modes?.bracketed_paste);
      return true;
    }
    if (event.shiftKey && !event.ctrlKey && !event.altKey && !event.metaKey &&
        (normalized === 'PageUp' || normalized === 'PageDown')) {
      event.preventDefault?.();
      const step = Math.max(1, this.grid.lines - 2);
      void this.scroll(normalized === 'PageUp' ? step : -step);
      return true;
    }
    const active = modes ?? this.modes;
    const encoded = encodeKey(event, active.app_cursor);
    if (encoded === null) {
      return false;
    }
    event.preventDefault?.();
    this.write(encoded);
    return true;
  }

  /**
   * Encodes a key the extra-keys row pressed.
   *
   * The row has key names, not key events, and its arrows have to become the
   * same bytes a physical arrow does - including the application-cursor
   * variant, or the arrows in `vi` and `less` would move nothing. Returns null
   * for the row's text keys (`/`, `-`, `|`, `~`), which go through `write`.
   */
  public encodeNamedKey(name: string): string | null {
    const arrow = this.modes.app_cursor;
    switch (name) {
      case 'esc': return '\x1b';
      case 'tab': return '\t';
      case 'up': return arrow ? '\x1bOA' : '\x1b[A';
      case 'down': return arrow ? '\x1bOB' : '\x1b[B';
      case 'left': return arrow ? '\x1bOD' : '\x1b[D';
      case 'right': return arrow ? '\x1bOC' : '\x1b[C';
      default: return null;
    }
  }

  /** Handles a paste, honouring the model's bracketed-paste mode. */
  public paste(text: string, bracketedPaste?: boolean): void {
    this.write(encodePaste(text, bracketedPaste ?? this.modes.bracketed_paste));
  }

  /**
   * Selects the text between two cells of the viewport.
   *
   * Copying on a phone is a long press followed by a drag; on a desktop it is
   * a press followed by the same drag with a mouse. Both end here: the cells
   * are the ones the window names, so the model and the pixels cannot disagree
   * about which text that is.
   */
  public async select(start: Cell, end: Cell = start): Promise<void> {
    const [first, last] =
      start.row < end.row || (start.row === end.row && start.column <= end.column)
        ? [start, end]
        : [end, start];
    if (this.selecting) {
      this.selectionStart = first;
      this.selectionEnd = last;
    }
    const run = async (): Promise<void> => {
      await this.transport.post('/api/terminal/select', {
        terminal: this.terminal, action: 'start', row: first.row, column: first.column,
      });
      if (last.row !== first.row || last.column !== first.column) {
        await this.transport.post('/api/terminal/select', {
          terminal: this.terminal, action: 'extend', row: last.row, column: last.column,
        });
      }
    };
    this.selectionQueue = this.selectionQueue.then(run).catch(() => {});
    await this.selectionQueue;
  }

  /** Drops the selection, so the screen paints plain again. */
  public async clearSelection(): Promise<void> {
    this.selectionQueue = this.selectionQueue.then(async () => {
      await this.transport.post('/api/terminal/select', { terminal: this.terminal, action: 'clear' });
    }).catch(() => {});
    await this.selectionQueue;
  }

  /** The selected text, or null when nothing is selected. */
  public async selectedText(): Promise<string | null> {
    await this.selectionQueue;
    const reply = await this.transport.get<{ success?: boolean; text?: string | null; error?: string }>(
      `/api/terminal/selection?terminal=${encodeURIComponent(this.terminal)}`,
    );
    if (!reply?.success) throw new Error(reply?.error || 'Cannot read terminal selection.');
    return reply.text ?? null;
  }

  /**
   * Copies the selection to the clipboard.
   *
   * The text comes from the model, not from the painted canvas: a canvas has no
   * text to read, and rebuilding it from cells would get wrapped lines and wide
   * glyphs wrong in exactly the cases people copy text for.
   */
  public async copySelection(): Promise<string | null> {
    const text = await this.selectedText();
    if (!text) return null;
    await this.writeClipboard(text);
    await this.endSelection();
    return text;
  }

  /** Copies the retained model buffer, not the canvas or raw escape sequences. */
  public async copyAllText(): Promise<string | null> {
    const reply = await this.transport.get<{ success?: boolean; text?: string; error?: string }>(
      `/api/terminal/text?terminal=${encodeURIComponent(this.terminal)}`,
    );
    if (!reply?.success) throw new Error(reply?.error || 'Cannot read terminal text.');
    if (!reply.text) return null;
    await this.writeClipboard(reply.text);
    return reply.text;
  }

  /** A mouse drag copies without removing its highlight. */
  private async copySelectionKeepHighlight(): Promise<void> {
    if (this.stopped) return;
    try {
      const text = await this.selectedText();
      if (!text || this.stopped) return;
      await this.writeClipboard(text);
    } catch { this.onClipboardError?.(); }
  }

  /** Write via the native OS clipboard and WebView clipboard API, with a textarea fallback. */
  private async writeClipboard(text: string): Promise<void> {
    const doc = this.renderer.element.ownerDocument;
    const win = doc?.defaultView;
    const nativeWrote = await writeNativeClipboardText(text, win);
    try {
      const clipboard = win?.navigator?.clipboard;
      if (clipboard?.writeText) { await clipboard.writeText(text); return; }
    } catch { /* Fall back to native clipboard result or the document copy command. */ }
    if (nativeWrote) return;
    const field = doc.createElement('textarea');
    field.value = text;
    field.setAttribute('readonly', '');
    field.style.position = 'fixed';
    field.style.left = '-10000px';
    doc.body.appendChild(field);
    field.select();
    let copied = false;
    try { copied = doc.execCommand('copy'); } catch { /* Report failure below. */ }
    field.remove();
    if (!copied) throw new Error('Cannot copy terminal text to the clipboard.');
  }

  private readClipboardViaExecCommand(doc: Document): string | null {
    if (typeof doc.execCommand !== 'function' || !doc.body) {
      return null;
    }
    const active = doc.activeElement as HTMLElement | null;
    const field = doc.createElement('textarea');
    field.style.position = 'fixed';
    field.style.left = '-10000px';
    field.style.top = '0';
    field.style.opacity = '0';
    doc.body.appendChild(field);
    let captured: string | null = null;
    const onPaste = (ev: ClipboardEvent): void => {
      ev.stopPropagation();
      const data = ev.clipboardData?.getData('text');
      if (typeof data === 'string') {
        captured = data;
        ev.preventDefault();
      }
    };
    field.addEventListener('paste', onPaste);
    let ok = false;
    try {
      field.focus();
      ok = doc.execCommand('paste');
    } catch {
      ok = false;
    } finally {
      field.removeEventListener('paste', onPaste);
      field.remove();
      try { active?.focus?.(); } catch { /* Ignore focus restore errors. */ }
    }
    if (captured !== null) {
      return captured;
    }
    return ok ? field.value : null;
  }

  private async readClipboardText(): Promise<string> {
    const doc = this.renderer.element.ownerDocument;
    const win = doc?.defaultView;

    const nativeText = await readNativeClipboardText(win);
    if (nativeText !== null && nativeText.length > 0) {
      return nativeText;
    }

    let webError: unknown = null;
    const clipboard = win?.navigator?.clipboard;
    if (clipboard && typeof clipboard.readText === 'function') {
      try {
        const text = await clipboard.readText();
        if (typeof text === 'string') {
          return text;
        }
        return '';
      } catch (err) {
        webError = err;
      }
    } else {
      webError = new Error('Clipboard unavailable');
    }

    if (nativeText !== null) {
      return nativeText;
    }

    if (doc) {
      const fallback = this.readClipboardViaExecCommand(doc);
      if (fallback !== null) {
        return fallback;
      }
    }

    throw webError ?? new Error('Clipboard unavailable');
  }

  /** Paste only after an explicit gesture; never forward a refused read. */
  public async pasteClipboard(bracketedPaste?: boolean): Promise<boolean> {
    try {
      const text = await this.readClipboardText();
      if (text && !this.stopped) {
        if (this.selecting) {
          void this.endSelection();
        }
        this.paste(text, bracketedPaste);
        return true;
      }
      return false;
    } catch {
      this.onClipboardError?.();
      return false;
    }
  }

  private readonly handleContextMenu = (event: MouseEvent): void => {
    event.preventDefault();
    const pointerType = (event as MouseEvent & { pointerType?: string }).pointerType;
    if (
      this.stopped ||
      this.isEmulatedMouse() ||
      this.drag !== null ||
      this.mouseDrag !== null ||
      pointerType === 'touch'
    ) {
      return;
    }
    void this.pasteClipboard();
  };

  private readonly handleContainerContextMenu = (event: MouseEvent): void => {
    if (event.target === this.canvas) {
      return;
    }
    this.handleContextMenu(event);
  };

  /** Scrolls the model's viewport; positive is up into history. */
  public async scroll(lines: number): Promise<void> {
    if (lines === 0) {
      return;
    }
    // Scrolling is a view operation, not a shell input: it must not enter the
    // input queue, or a wheel spin would arrive as keystrokes behind a paste.
    try {
      await this.transport.post('/api/terminal/scroll', { terminal: this.terminal, lines });
    } catch {
      // A screen that cannot scroll stays where it is; nothing is lost.
    }
  }

  /**
   * A tap on the terminal is a tap into it.
   *
   * The canvas cannot take focus, so this is what raises the soft keyboard on a
   * phone; tapping an already-focused terminal dismisses it, so the person can
   * see the bottom of the screen without hunting for a back button.
   */
  private readonly handleTap = (): void => {
    if (this.stopped || !this.keyboard) {
      return;
    }
    if (this.suppressNextTap) {
      this.suppressNextTap = false;
      return;
    }
    if (this.selecting) {
      void this.endSelection();
      return;
    }
    this.keyboard.toggle();
  };

  /**
   * If a touch lands near either end of an open selection, returns the opposite
   * end as the fixed anchor so dragging adjusts whichever boundary was grabbed.
   */
  private selectionHandleAnchor(touch: { clientX: number; clientY: number }): Cell | null {
    if (!this.selecting || !this.selectionStart) {
      return null;
    }
    const startCell = this.selectionStart;
    const endCell = this.selectionEnd ?? startCell;
    const box = this.renderer.element.getBoundingClientRect?.() ?? { left: 0, top: 0 };
    const size = this.renderer.cellSize();
    const cw = size.width || 9;
    const ch = size.height || 18;
    const startX = box.left + startCell.column * cw;
    const startY = box.top + startCell.row * ch + ch * 0.25;
    const endX = box.left + (endCell.column + 1) * cw;
    const endY = box.top + endCell.row * ch + ch * 0.75;
    const distStart = Math.hypot(touch.clientX - startX, touch.clientY - startY);
    const distEnd = Math.hypot(touch.clientX - endX, touch.clientY - endY);
    if (Math.min(distStart, distEnd) > TerminalSession.HANDLE_HIT_RADIUS_PX) {
      return null;
    }
    return distStart < distEnd ? endCell : startCell;
  }

  /**
   * Drags through scrollback or adjusts an open touch selection.
   *
   * The model's viewport moves, not the page: scrolling a canvas terminal by
   * scrolling the document would move the keyboard and the extra-keys row with
   * it and leave the prompt behind. A drag is accumulated in whole cells so a
   * slow drag is not a request per pixel.
   */
  private readonly handleTouchStart = (event: TouchEvent): void => {
    if (this.stopped) {
      return;
    }
    // A touch also fires emulated mouse events; the mouse handlers use this
    // stamp to stay out of a finger's way.
    this.lastTouch = Date.now();
    this.cancelLongPress();
    if (event.touches.length > 1) {
      this.drag = null;
      return;
    }
    const touch = event.touches[0];
    if (!touch) {
      return;
    }
    const start = this.cellAt(touch);
    const handleAnchor = this.selectionHandleAnchor(touch);
    if (handleAnchor) {
      this.drag = {
        x: touch.clientX,
        y: touch.clientY,
        lines: 0,
        selecting: true,
        moved: false,
        start,
        anchor: handleAnchor,
      };
      return;
    }
    this.drag = {
      x: touch.clientX,
      y: touch.clientY,
      lines: 0,
      selecting: false,
      moved: false,
      start,
      anchor: start,
    };
    // A press that stays still becomes a selection at the new cell (even when a
    // previous selection was open elsewhere); a press that moves scrolls, and a
    // quick tap away from an open selection dismisses it.
    this.longPress = setTimeout(() => {
      this.longPress = null;
      if (this.drag) {
        this.drag.selecting = true;
        this.drag.anchor = start;
      }
      this.suppressNextTap = true;
      this.beginSelection(start);
    }, TerminalSession.LONG_PRESS_MS);
  };

  private readonly handleTouchMove = (event: TouchEvent): void => {
    if (this.stopped || !this.drag) {
      return;
    }
    const touch = event.touches[0];
    if (!touch) {
      return;
    }
    if (this.drag.selecting) {
      // Dragging with a selection gesture active adjusts the grabbed boundary
      // relative to the opposite anchor, rather than staying stuck on the
      // original press cell.
      event.preventDefault?.();
      this.drag.moved = true;
      const cell = this.cellAt(touch);
      void this.select(this.drag.anchor, cell);
      return;
    }
    const drift = Math.hypot(touch.clientX - this.drag.x, touch.clientY - this.drag.y);
    if (!this.drag.moved && drift < TerminalSession.TOUCH_SLOP_PX) {
      return;
    }
    this.drag.moved = true;
    // A finger that moved past touch slop is scrolling, not long-pressing.
    this.cancelLongPress();
    const cell = this.renderer.cellSize().height || 18;
    // Dragging down reveals what is above, which is the history; the model
    // counts positive lines as going up, so the sign is inverted from the
    // finger's.
    const delta = this.drag.y - touch.clientY;
    const lines = Math.trunc(delta / cell);
    if (lines === this.drag.lines) {
      return;
    }
    // Cancelling the move is what stops the browser turning this drag into a
    // click at the end of it, and a click would toggle the keyboard shut over
    // the scrollback the person just opened.
    event.preventDefault?.();
    const step = lines - this.drag.lines;
    this.drag.lines = lines;
    void this.scroll(step);
  };

  private readonly handleTouchEnd = (): void => {
    const drag = this.drag;
    this.cancelLongPress();
    this.drag = null;
    // The emulated mouse events of this touch arrive right after it; the stamp
    // has to be the release, not the press, or a long drag's mouse events
    // would fall outside the window that ignores them.
    this.lastTouch = Date.now();
    if (drag?.selecting) {
      this.suppressNextTap = true;
      if (this.selecting) void this.copySelectionKeepHighlight();
      return;
    }
    if (drag?.moved) {
      this.suppressNextTap = true;
      return;
    }
    if (this.selecting) {
      // Tapping outside the selection handles dismisses the open selection
      // instead of leaving the initial anchor stuck on screen.
      this.suppressNextTap = true;
      void this.endSelection();
    }
  };

  private readonly handleTouchCancel = (): void => {
    this.cancelLongPress();
    this.drag = null;
    this.lastTouch = Date.now();
  };

  private cancelLongPress(): void {
    if (this.longPress !== null) {
      clearTimeout(this.longPress);
      this.longPress = null;
    }
  }

  /** Where a touch or a mouse landed, in cells of the visible screen. */
  private cellAt(touch: { clientX: number; clientY: number }): Cell {
    const box = this.renderer.element.getBoundingClientRect?.() ?? { left: 0, top: 0 };
    const size = this.renderer.cellSize();
    const width = size.width || 9;
    const height = size.height || 18;
    // A mouse drag is allowed to leave the canvas, and the selection it is
    // making should reach the edge of the screen rather than a row or column
    // the grid does not have.
    return {
      row: Math.min(Math.max(0, Math.floor((touch.clientY - box.top) / height)),
        Math.max(0, this.grid.lines - 1)),
      column: Math.min(Math.max(0, Math.floor((touch.clientX - box.left) / width)),
        Math.max(0, this.grid.columns - 1)),
    };
  }

  /** True while a touch is close enough that these mouse events are its echoes. */
  private isEmulatedMouse(): boolean {
    return Date.now() - this.lastTouch < TerminalSession.TOUCH_MOUSE_GAP_MS;
  }

  /**
   * Pressing the left button anchors a selection.
   *
   * One press anchors a drag, two select the word under the pointer and three
   * the whole line - the gesture every desktop terminal teaches. Any other
   * button is left alone on purpose: the right one belongs to the WebView's own
   * menu, which is where the canvas can still be copied as an image.
   */
  private readonly handleMouseDown = (event: MouseEvent): void => {
    if (this.stopped || event.button !== 0 || this.isEmulatedMouse()) {
      return;
    }
    if (!this.keyboard) {
      this.focusSurface();
      const active = this.eventDoc?.activeElement as HTMLElement | null | undefined;
      if (active && active !== this.canvas && active !== this.eventDoc?.body && !this.container.contains?.(active)) {
        try { active.blur?.(); } catch { /* Ignore focus errors. */ }
      }
    }
    // Cancelling the press is what stops the WebView turning the drag into a
    // native drag of the canvas picture or a selection of the page around it.
    event.preventDefault?.();
    const cell = this.cellAt(event);
    if (event.detail >= 3) {
      const line = this.lineRange(cell);
      this.openSelection(line.start, line.end);
      this.mouseDrag = { anchor: line.start, moved: true };
      return;
    }
    if (event.detail === 2) {
      const word = this.wordRange(cell);
      this.openSelection(word.start, word.end);
      this.mouseDrag = { anchor: word.start, moved: true };
      return;
    }
    // A shift-press adds to the selection that is open instead of starting a
    // new one, which is how a selection too large to drag in one go is made.
    if (event.shiftKey && this.selecting && this.selectionStart) {
      this.mouseDrag = { anchor: this.selectionStart, moved: true };
      this.selectionEnd = cell;
      void this.select(this.selectionStart, cell);
      return;
    }
    // A plain press clears whatever was highlighted: a click on a terminal is
    // a click *into* it, and an old selection surviving it is one nobody can
    // tell apart from the new one about to be made.
    if (this.selecting) {
      void this.endSelection();
    }
    this.mouseDrag = { anchor: cell, moved: false };
  };

  private readonly handleMouseMove = (event: MouseEvent): void => {
    const drag = this.mouseDrag;
    if (this.stopped || !drag) {
      return;
    }
    const cell = this.cellAt(event);
    if (!drag.moved) {
      if (cell.row === drag.anchor.row && cell.column === drag.anchor.column) {
        return;
      }
      // The selection opens on the first cell of real movement, not on the
      // press: a click that never moves must stay a click.
      drag.moved = true;
      this.beginSelection(drag.anchor);
    }
    event.preventDefault?.();
    this.selectionEnd = cell;
    void this.select(drag.anchor, cell);
  };

  private readonly handleMouseUp = (event: MouseEvent): void => {
    const drag = this.mouseDrag;
    if (!drag) {
      return;
    }
    this.mouseDrag = null;
    if (this.stopped || event.button !== 0 || this.isEmulatedMouse()) {
      return;
    }
    if (!drag.moved) {
      return;
    }
    // A finished drag has said what it wants: the text goes to the clipboard
    // without another keystroke, and the highlight stays so the person can see
    // what was copied. The next plain click clears it.
    void this.copySelectionKeepHighlight();
  };

  /**
   * The word around a cell, read from the last painted frame.
   *
   * The frame's cells are the text - the same reason copying reads the model -
   * and the boundaries are the separators every terminal agrees on: whitespace
   * and the brackets and quotes that group arguments. Dots, slashes, dashes and
   * colons are word characters, so a double-click takes a whole path or URL,
   * which is what a double-click in a terminal is usually for.
   */
  private wordRange(cell: Cell): { start: Cell; end: Cell } {
    const frame = this.lastFrame;
    const row = cell.row;
    if (!frame || row < 0 || row >= frame.lines || cell.column < 0 || cell.column >= frame.columns) {
      return { start: cell, end: cell };
    }
    const charAt = (column: number): string => {
      const snapshot = frame.cells[row * frame.columns + column];
      // A cell with no text of its own is the spacer of the wide glyph before
      // it (or hidden text): it belongs to its neighbour and ends no word. A
      // blank cell is reported as the space it paints as.
      if (!snapshot) {
        return ' ';
      }
      if (snapshot.text.length === 0) {
        return '';
      }
      return String.fromCodePoint(snapshot.text[0]!);
    };
    const isSeparator = (column: number): boolean => {
      const character = charAt(column);
      return character !== '' && isWordSeparator(character);
    };
    if (isSeparator(cell.column)) {
      return { start: cell, end: cell };
    }
    let start = cell.column;
    while (start > 0 && !isSeparator(start - 1)) {
      start -= 1;
    }
    let end = cell.column;
    while (end < frame.columns - 1 && !isSeparator(end + 1)) {
      end += 1;
    }
    return { start: { row, column: start }, end: { row, column: end } };
  }

  /** The whole line a cell is on; the model trims the blanks when it is read. */
  private lineRange(cell: Cell): { start: Cell; end: Cell } {
    const columns = Math.max(1, this.lastFrame?.columns ?? this.grid.columns);
    return { start: { row: cell.row, column: 0 }, end: { row: cell.row, column: columns - 1 } };
  }

  private beginSelection(start: Cell): void {
    this.openSelection(start, start);
  }

  /** Opens a selection over a range and tells the model to draw it. */
  private openSelection(start: Cell, end: Cell): void {
    const [first, last] =
      start.row < end.row || (start.row === end.row && start.column <= end.column)
        ? [start, end]
        : [end, start];
    const wasSelecting = this.selecting;
    this.selecting = true;
    if (!wasSelecting) {
      this.onSelection?.(true);
    }
    this.selectionStart = first;
    this.selectionEnd = last;
    if (this.drag) {
      this.drag.selecting = true;
      this.drag.start = first;
      this.drag.anchor = first;
    }
    void this.select(first, last);
  }

  /** Ends a selection and tells the model to stop drawing one. */
  public async endSelection(): Promise<void> {
    if (!this.selecting) {
      return;
    }
    this.selecting = false;
    this.selectionStart = null;
    this.selectionEnd = null;
    this.onSelection?.(false);
    await this.clearSelection();
  }

  /** Where the open selection reaches, for a copy button or a shortcut. */
  public get selection(): { start: Cell; end: Cell } | null {
    if (!this.selecting || !this.selectionStart) {
      return null;
    }
    return { start: this.selectionStart, end: this.selectionEnd ?? this.selectionStart };
  }

  /** A wheel spin is a short drag: the same three-line step every terminal uses. */
  private readonly handleWheel = (event: WheelEvent): void => {
    if (this.stopped || event.deltaY === 0) {
      return;
    }
    event.preventDefault?.();
    const lines = Math.sign(event.deltaY) * 3;
    void this.scroll(-lines);
  };

  private poll(): void {
    if (this.stopped || this.isDocumentHidden()) {
      return;
    }
    if (this.timer !== null) {
      clearTimeout(this.timer);
    }
    const delay = this.transientPollFailures > 0
      ? Math.min(Math.max(this.pollInterval * 4, 250), 1000)
      : this.pollInterval;
    this.timer = setTimeout(() => {
      this.timer = null;
      // A session can end between the timer being set and it firing - the
      // window closing is the common case - and polling from there would ask
      // for a frame of a terminal the caller has already been told about.
      if (this.stopped || this.isDocumentHidden()) {
        return;
      }
      void this.refresh();
    }, delay);
  }

  private static isAuthoritativeTerminalError(error: unknown): string | null {
    if (!error || typeof error !== 'object') {
      return null;
    }
    const status = (error as { status?: unknown }).status;
    if (status === 400 || status === 404) {
      const msg = (error as { message?: unknown }).message;
      return typeof msg === 'string' && msg.trim() ? msg : '';
    }
    return null;
  }

  private async refresh(): Promise<void> {
    if (this.stopped || this.isDocumentHidden()) {
      return;
    }
    if (this.refreshInFlight) {
      this.refreshQueued = true;
      return;
    }
    this.refreshInFlight = true;
    let reply: FrameReply | null = null;
    let caughtError: unknown = null;
    let hasError = false;
    try {
      reply = await this.transport.get<FrameReply>(
        `/api/terminal/frame?terminal=${encodeURIComponent(this.terminal)}`,
      );
    } catch (error) {
      caughtError = error;
      hasError = true;
      reply = null;
    } finally {
      this.refreshInFlight = false;
    }
    if (this.stopped) {
      return;
    }
    if (this.isDocumentHidden()) {
      // Any in-flight IPC rejection caused by Android pausing the WebView
      // while switching apps is ignored; `visibilitychange` refreshes on return.
      this.refreshQueued = false;
      return;
    }
    if (reply && reply.success && reply.frame) {
      this.pollFailures = 0;
      this.transientPollFailures = 0;
      const frame = reply.frame;
      if (frame.modes.app_cursor !== this.modes.app_cursor) {
        // The on-screen row holds its own copy of this; nothing else changes it.
        this.onModes?.(frame.modes);
      }
      this.modes = frame.modes;
      // A double-click reads word borders from the cells the model last sent;
      // the canvas itself has no text to read them from.
      this.lastFrame = frame;
      this.renderer.render(frame);
      if (frame.title !== this.lastTitle) {
        this.lastTitle = frame.title;
        this.onTitle?.(frame.title);
      }
      this.onFrame?.(frame);
      // Layout changes can resize a container without a window resize event.
      // In that case update the remote PTY as well as the local grid.
      const resized = this.renderer.takeResize(this.grid);
      if (resized) {
        this.renderer.resizeBackingStore();
        this.renderer.repaint();
        this.onResize?.(resized);
        void this.resize(resized);
      }
      // The keyboard follows the cursor, not the element's last position: on a
      // phone this is what keeps the input method's candidate window at the
      // prompt instead of in the corner it was first put in.
      const rect = this.renderer.cursorRect();
      if (rect) {
        this.keyboard?.moveTo(rect);
      }
      if (!reply.alive) {
        this.finish(reply.error ?? null, true);
        return;
      }
    } else {
      const authoritativeError = TerminalSession.isAuthoritativeTerminalError(caughtError);
      const authoritative =
        (reply !== null && reply.success === false) ||
        authoritativeError !== null ||
        (!hasError && reply === null);
      if (authoritative) {
        if (++this.pollFailures >= 5) {
          // Five authoritative refusals in a row is a terminal that is gone on
          // the backend; report its reason rather than leaving a dead screen.
          const reason = (reply && reply.error)
            ? reply.error
            : (authoritativeError || null);
          this.finish(reason, true);
          return;
        }
      } else if (++this.transientPollFailures >= 120) {
        // Transient WebView IPC stalls during mobile app resume recover within
        // a few ticks; only give up if the bridge stays unreachable for ~30s+.
        this.finish(null, false);
        return;
      }
    }
    // A refresh that ended the session has already told the caller; scheduling
    // another poll here would ask for a frame of a terminal that is gone.
    if (this.stopped) {
      return;
    }
    if (this.refreshQueued) {
      this.refreshQueued = false;
      void this.refresh();
      return;
    }
    this.poll();
  }

  private finish(reason: string | null, backendClosed = true): void {
    if (this.stopped) {
      return;
    }
    if (backendClosed) {
      this.backendClosed = true;
    }
    this.stop();
    this.onEnded?.(reason);
  }
}
