import { nativeCommand, type RemoteInput } from './input';

export interface HostSurface {
  prepare(): Promise<MediaStreamTrack>;
  grant(sequence: number, ttlMs: number): void;
  input(event: RemoteInput): void;
  stop(): boolean | Promise<boolean>;
}

type CanvasTrack = MediaStreamTrack & { requestFrame(): void };

function canvasTrack(canvas: HTMLCanvasElement): CanvasTrack {
  const track = canvas.captureStream(0).getVideoTracks()[0] as CanvasTrack | undefined;
  if (!track) throw new Error('The test video track could not be created.');
  track.enabled = false;
  track.contentHint = 'detail';
  return track;
}

const sampleLines = [
  'Type a short note here: ',
  '',
  'This is a synthetic document for attended session testing.',
  'Click a line, enter text, or scroll to see the change here.',
  '',
  'Session checklist',
  'Confirm the participant and device before accepting.',
  'Check that the first picture is readable.',
  'Enter a short note and verify that it appears.',
  'Scroll to the bottom of the document.',
  'Use Stop and check the endpoint receipt.',
  '',
  'Test inventory',
  'Device    DEMO-PC',
  'Business  8 West Lab',
  'Owner     Local test participant',
  '',
  'End of test document.',
];

const managedSampleLines = sampleLines.map((line, index) => {
  if (index === 2) return 'This is a synthetic document for managed session testing.';
  if (index === 6) return 'Verify the participant and the test document.';
  if (index === 13) return 'Device    Front desk';
  if (index === 14) return 'Business  Example client';
  if (index === 15) return 'Owner     Synthetic test host';
  return line;
});

export class SyntheticSurface implements HostSurface {
  private readonly canvas: HTMLCanvasElement;
  private readonly context: CanvasRenderingContext2D;
  private readonly lines: string[];
  private line = 0;
  private column: number;
  private top = 0;
  private x = 0;
  private y = 0;
  private focused = true;
  private caretVisible = true;
  private pressed = new Set<number>();
  private track?: CanvasTrack;
  private heartbeat?: number;
  private leaseDeadline = 0;

  constructor(canvas: HTMLCanvasElement, private readonly activity: HTMLElement, private readonly managedTest = false) {
    this.canvas = canvas;
    this.lines = [...(managedTest ? managedSampleLines : sampleLines)];
    this.column = this.lines[0]?.length ?? 0;
    canvas.width = 960;
    canvas.height = 600;
    const context = canvas.getContext('2d', { alpha: false });
    if (!context) throw new Error('Canvas is unavailable.');
    this.context = context;
    this.paint();
  }

  async prepare(): Promise<MediaStreamTrack> {
    this.track = canvasTrack(this.canvas);
    return this.track;
  }

  grant(_sequence: number, ttlMs: number): void {
    if (!this.track) return; // A late grant after Stop must not restart the heartbeat.
    this.leaseDeadline = performance.now() + ttlMs;
    this.track.enabled = true;
    this.paint();
    // The first grant can paint before replaceTrack attaches the sender. With captureStream(0)
    // requestFrame alone cannot deliver another picture of a completely idle canvas.
    this.heartbeat ??= window.setInterval(() => {
      if (!this.track || performance.now() >= this.leaseDeadline) return;
      this.caretVisible = !this.caretVisible;
      this.paint();
    }, 500);
  }

  input(event: RemoteInput): void {
    switch (event.type) {
      case 'release':
        this.pressed.clear();
        break;
      case 'move':
        this.x = event.x * this.canvas.width / 65535;
        this.y = event.y * this.canvas.height / 65535;
        break;
      case 'button':
        if (event.down && event.button === 0) this.positionCursor();
        break;
      case 'wheel':
        this.top = Math.max(0, Math.min(this.lines.length - 10, this.top - event.delta / 120 * 2));
        this.activity.textContent = `Scrolled to line ${this.top + 1}`;
        break;
      case 'key':
        if (event.down && this.focused) {
          this.pressed.add(event.vk);
          this.edit(event.key);
        } else if (!event.down) {
          this.pressed.delete(event.vk);
        }
        break;
    }
    this.paint();
  }

  stop(): boolean {
    this.leaseDeadline = 0;
    this.pressed.clear();
    this.focused = false;
    window.clearInterval(this.heartbeat);
    this.heartbeat = undefined;
    this.track?.stop();
    this.track = undefined;
    this.activity.textContent = 'Test document sharing ended.';
    this.lines.splice(0, this.lines.length, ...(this.managedTest ? managedSampleLines : sampleLines));
    this.top = 0;
    this.paint();
    return true;
  }

  private positionCursor(): void {
    this.focused = this.x >= 65 && this.x <= 895 && this.y >= 183 && this.y < 523;
    if (!this.focused) return;
    this.line = Math.min(this.lines.length - 1, this.top + Math.floor((this.y - 183) / 34));
    this.column = Math.min(this.lines[this.line]?.length ?? 0, Math.max(0, Math.round((this.x - 108) / 10.84)));
    this.activity.textContent = `Editing line ${this.line + 1}`;
  }

  private edit(key: string): void {
    const current = this.lines[this.line] ?? '';
    if (key === 'ArrowLeft') this.column = Math.max(0, this.column - 1);
    else if (key === 'ArrowRight') this.column = Math.min(current.length, this.column + 1);
    else if (key === 'Home') this.column = 0;
    else if (key === 'End') this.column = current.length;
    else if (key === 'ArrowUp' || key === 'ArrowDown') {
      this.line = Math.max(0, Math.min(this.lines.length - 1, this.line + (key === 'ArrowUp' ? -1 : 1)));
      this.column = Math.min(this.lines[this.line]?.length ?? 0, this.column);
    } else if (key === 'Backspace' && this.column > 0) {
      this.lines[this.line] = current.slice(0, this.column - 1) + current.slice(this.column);
      this.column--;
    } else if (key === 'Delete') {
      this.lines[this.line] = current.slice(0, this.column) + current.slice(this.column + 1);
    } else if (key === 'Enter' && this.lines.length < 160) {
      this.lines.splice(this.line, 1, current.slice(0, this.column), current.slice(this.column));
      this.line++;
      this.column = 0;
    } else if (key.length === 1 && key >= ' ' && key !== '\x7f' && current.length < 68) {
      this.lines[this.line] = current.slice(0, this.column) + key + current.slice(this.column);
      this.column++;
    } else {
      return;
    }
    this.top = Math.min(this.line, Math.max(this.top, this.line - 9));
    this.activity.textContent = `Line ${this.line + 1} · ${this.lines[this.line]?.length ?? 0} characters`;
  }

  private paint(): void {
    const ctx = this.context;
    ctx.fillStyle = '#edf4f0';
    ctx.fillRect(0, 0, 960, 600);
    ctx.fillStyle = '#12272f';
    ctx.font = '600 19px "Segoe UI", sans-serif';
    ctx.fillText('Frontera test workspace', 65, 56);
    ctx.fillStyle = '#fffdf8';
    ctx.fillRect(64, 84, 832, 463);
    ctx.strokeStyle = '#b7c9c5';
    ctx.strokeRect(64.5, 84.5, 831, 462);
    ctx.fillStyle = '#142831';
    ctx.font = '600 32px "Segoe UI", sans-serif';
    ctx.fillText(this.managedTest ? 'Managed session check' : 'Attended session check', 90, 137);
    ctx.fillStyle = '#53676e';
    ctx.font = '16px "Segoe UI", sans-serif';
    ctx.fillText('Simulated document · 8 West Lab', 90, 164);
    for (let row = 0; row < 10; row++) {
      const index = this.top + row;
      const line = this.lines[index];
      if (line === undefined) break;
      const y = 206 + row * 34;
      if (index === this.line && this.focused) {
        ctx.fillStyle = '#d9efea';
        ctx.fillRect(78, y - 23, 804, 34);
      }
      ctx.fillStyle = '#52666b';
      ctx.font = '14px Consolas, monospace';
      ctx.fillText(String(index + 1).padStart(2, '0'), 82, y);
      ctx.fillStyle = '#182931';
      ctx.font = '18px Consolas, monospace';
      ctx.fillText(line, 108, y, 755);
      if (index === this.line && this.focused && this.caretVisible) {
        const x = 108 + ctx.measureText(line.slice(0, this.column)).width;
        ctx.fillStyle = '#087d70';
        ctx.fillRect(x, y - 18, 2, 22);
      }
    }
    ctx.fillStyle = '#53676e';
    ctx.font = '16px "Segoe UI", sans-serif';
    ctx.fillText(`Lines ${this.top + 1}–${Math.min(this.top + 10, this.lines.length)} of ${this.lines.length}`, 65, 578);
    if (this.x || this.y) {
      ctx.strokeStyle = '#087d70';
      ctx.lineWidth = 2;
      ctx.strokeRect(this.x - 3, this.y - 3, 6, 6);
      ctx.lineWidth = 1;
    }
    this.frame();
  }

  private frame(): void {
    if (this.track && this.leaseDeadline > performance.now()) this.track.requestFrame();
  }
}

export type Bridge = {
  postMessage(value: string): void;
  addEventListener(type: 'message' | 'sharedbufferreceived', callback: (event: MessageEvent) => void): void;
  releaseBuffer(buffer: ArrayBuffer): void;
};

export const managedNativePage = 'https://frontera-host.invalid/managed.html';

export function trustedBridge(): Bridge | undefined {
  const managed = location.href === managedNativePage;
  if (!managed && (location.origin !== 'https://frontera-host.invalid' || location.pathname !== '/index.html')) return;
  const bridge = (window as Window & { chrome?: { webview?: Bridge } }).chrome?.webview;
  if (!managed || (typeof bridge?.postMessage === 'function' && typeof bridge.addEventListener === 'function' &&
      typeof bridge.releaseBuffer === 'function')) return bridge;
}

export class NativeSurface implements HostSurface {
  private track?: CanvasTrack;
  private context?: CanvasRenderingContext2D;
  private framePixels?: ImageData;
  private framePending = false;
  private frameTimer?: number;
  private leaseDeadline = 0;
  private requested = false;
  private closing = false;
  private ended = false;
  private prepareResult?: { resolve: (track: MediaStreamTrack) => void; reject: (error: Error) => void };
  private stopResult?: (confirmed: boolean) => void;

  constructor(private readonly bridge: Bridge, private readonly onStopped: (message?: string) => void,
              private readonly managed = false) {
    bridge.addEventListener('message', event => this.receive(event.data));
    bridge.addEventListener('sharedbufferreceived', event => {
      this.buffer(event as MessageEvent & { getBuffer(): ArrayBuffer });
    });
  }

  private post(command: string): boolean {
    if (this.managed && command !== 'stop' && location.href !== managedNativePage) return false;
    try { this.bridge.postMessage(command); return true; } catch { return false; }
  }

  prepare(): Promise<MediaStreamTrack> {
    if (this.closing || this.ended || this.requested) return Promise.reject(new Error('The local session is unavailable.'));
    this.requested = true;
    return new Promise((resolve, reject) => {
      this.prepareResult = { resolve, reject };
      if (!this.post('consent')) {
        this.prepareResult = undefined;
        reject(new Error('The Windows helper is unavailable.'));
      }
    });
  }

  grant(sequence: number, ttlMs: number): void {
    if (this.closing || !this.track) return;
    const deadline = performance.now() + ttlMs;
    if (!this.post(`lease ${sequence} ${ttlMs}`)) {
      this.onStopped('The Windows helper lost its connection.');
      return;
    }
    if (this.closing || !this.track || deadline <= performance.now()) return;
    this.leaseDeadline = deadline;
    this.track.enabled = true;
    this.scheduleFrame();
  }

  input(event: RemoteInput): void {
    if (this.requested && !this.ended && !this.closing && (event.type === 'release' || this.leaseDeadline > performance.now())) {
      if (!this.post(nativeCommand(event))) this.onStopped('The Windows helper lost its connection.');
    }
  }

  stop(): boolean | Promise<boolean> {
    this.closing = true;
    this.leaseDeadline = 0;
    window.clearTimeout(this.frameTimer);
    this.track?.stop();
    this.track = undefined;
    this.framePixels = undefined;
    this.context?.clearRect(0, 0, this.context.canvas.width, this.context.canvas.height);
    this.context = undefined;
    this.prepareResult?.reject(new Error('The local session stopped.'));
    this.prepareResult = undefined;
    if (this.ended) return true;
    return new Promise(resolve => {
      const timeout = window.setTimeout(() => {
        this.stopResult = undefined;
        resolve(false);
      }, 4_000);
      this.stopResult = confirmed => {
        window.clearTimeout(timeout);
        resolve(confirmed);
      };
      if (!this.post('stop')) {
        this.stopResult?.(false);
        this.stopResult = undefined;
      }
    });
  }

  private receive(value: unknown): void {
    if (typeof value !== 'string') return;
    const size = /^accepted (\d{1,5}) (\d{1,5})$/.exec(value);
    if (size && this.requested && this.prepareResult && !this.closing) {
      const width = Number(size[1]);
      const height = Number(size[2]);
      if (width < 1 || height < 1 || width * height * 4 > 64 * 1024 * 1024) {
        this.onStopped('The Windows helper reported an invalid screen size.');
        return;
      }
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const context = canvas.getContext('2d', { alpha: false });
      if (!context) {
        this.onStopped('The Windows helper could not prepare the screen view.');
        return;
      }
      try {
        this.context = context;
        this.framePixels = context.createImageData(width, height);
        this.track = canvasTrack(canvas);
        this.prepareResult.resolve(this.track);
      } catch {
        this.onStopped('The Windows helper could not prepare the screen view.');
      } finally {
        this.prepareResult = undefined;
      }
    } else if (size && this.managed && !this.closing) {
      this.onStopped('The Windows helper responded before access was authorized.');
    } else if (value === 'idle' && this.framePending) {
      this.framePending = false;
      this.scheduleFrame();
    } else if (value === 'declined') {
      const pending = this.prepareResult;
      pending?.reject(new DOMException('The Windows helper declined access.', 'NotAllowedError'));
      this.prepareResult = undefined;
      if (this.managed && !pending && !this.closing) this.onStopped('The Windows helper declined access.');
    } else if (value === 'stopped') {
      this.ended = true;
      this.stopResult?.(true);
      this.stopResult = undefined;
      if (!this.closing) this.onStopped();
    } else if (/^error [\w-]{1,96}$/.test(value)) {
      this.onStopped('The Windows helper interrupted screen sharing.');
    }
  }

  private scheduleFrame(): void {
    if (this.framePending || this.frameTimer !== undefined || this.closing || this.leaseDeadline <= performance.now()) return;
    this.frameTimer = window.setTimeout(() => {
      this.frameTimer = undefined;
      if (this.closing || this.leaseDeadline <= performance.now()) return;
      this.framePending = true;
      if (!this.post('frame')) this.onStopped('The Windows helper lost its connection.');
    }, 67);
  }

  private buffer(event: { getBuffer(): ArrayBuffer }): void {
    let buffer: ArrayBuffer | undefined;
    let invalid = false;
    try {
      buffer = event.getBuffer();
      const pixels = this.framePixels;
      if (this.framePending && !this.closing && this.leaseDeadline > performance.now() && pixels && this.context) {
        if (buffer.byteLength !== pixels.data.length) {
          invalid = true;
        } else {
          pixels.data.set(new Uint8Array(buffer));
          this.context.putImageData(pixels, 0, 0);
          this.track?.requestFrame();
        }
      }
    } catch {
      invalid = true;
    } finally {
      if (buffer) {
        try { this.bridge.releaseBuffer(buffer); } catch { invalid = true; }
      }
      this.framePending = false;
      if (invalid) this.onStopped('The Windows helper returned an invalid frame.');
      else this.scheduleFrame();
    }
  }
}
