import type { Duplex } from 'node:stream';
import { setImmediate as defer } from 'node:timers';
import {
  encodeFrame, FrameDecoder, FrameFlag, HEADER_BYTES, MAX_FRAME_BYTES, MAX_METADATA_BYTES, MAX_PAYLOAD_BYTES,
  MessageType, ProtocolError, RequestLedger,
  type EncodedFrame, type EndpointRole, type Frame, type JsonObject,
} from '../../protocol/src/index.js';

export class TransportError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'TransportError'; }
}

export interface FrameOptions {
  readonly transferId?: Uint8Array;
  readonly offset?: bigint;
}

export interface RequestOptions extends FrameOptions {
  readonly timeoutMs?: number;
  /**
   * Runs synchronously after correlation/transfer-ID checks and before the
   * Promise resolves or another frame is decoded. Use for response validation
   * and route registration; handle ordinary business ERROR frames without
   * throwing. A throw or returned thenable closes this connection.
   */
  readonly onResponse?: (frame: Frame) => void;
}

export interface WireConnectionOptions {
  readonly onRequest: (frame: Frame, connection: WireConnection) => void | Promise<void>;
  readonly onEvent?: (frame: Frame, connection: WireConnection) => void | Promise<void>;
  readonly onClose?: (code: string) => void;
  readonly requestTimeoutMs?: number;
  readonly writeTimeoutMs?: number;
  readonly handlerTimeoutMs?: number;
  readonly maxHandlers?: number;
  readonly maxReceiveBytes?: number;
  readonly maxControlFrames?: number;
  readonly maxControlBytes?: number;
  readonly maxDataFrames?: number;
  readonly maxDataBytes?: number;
  readonly maxPendingRequests?: number;
  readonly readChunkBytes?: number;
  /** Inbound-only header limits; outbound responses retain protocol ceilings. */
  readonly maxInboundMetadataBytes?: number;
  readonly maxInboundPayloadBytes?: number;
}

interface Budgets {
  requestTimeoutMs: number; writeTimeoutMs: number; handlerTimeoutMs: number;
  maxHandlers: number; maxReceiveBytes: number; maxControlFrames: number;
  maxControlBytes: number; maxDataFrames: number; maxDataBytes: number;
  maxPendingRequests: number; readChunkBytes: number;
}

interface WriteJob {
  encoded: EncodedFrame | null;
  readonly bytes: number;
  readonly data: boolean;
  readonly requestId?: bigint;
  readonly resolve: () => void;
  readonly reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout> | null;
  settled: boolean;
  started: boolean;
}

interface PendingReply {
  readonly transferId: Uint8Array;
  readonly onResponse: ((frame: Frame) => void) | undefined;
  readonly resolve: (frame: Frame) => void;
  readonly reject: (error: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
  readonly deadlineMs: number;
}

interface HandlerJob {
  readonly frame: Frame; readonly bytes: number;
  readonly done: Promise<void>; readonly settle: () => void;
}
interface ActiveHandler { readonly job: HandlerJob; readonly timer: ReturnType<typeof setTimeout> }

// Includes the decoder's transfer-id copy and its persistent empty header buffer
// after handing a complete frame to a handler.
const PARSER_RESERVATION = MAX_FRAME_BYTES + 16 + HEADER_BYTES;
const MAX_QUEUED_HANDLERS = 32;

function limit(value: number | undefined, fallback: number, max: number, min = 1): number {
  const resolved = value ?? fallback;
  if (!Number.isSafeInteger(resolved) || resolved < min || resolved > max) {
    throw new RangeError('Invalid transport budget');
  }
  return resolved;
}

function budgets(options: WireConnectionOptions): Budgets {
  return {
    requestTimeoutMs: limit(options.requestTimeoutMs, 10_000, 60_000),
    writeTimeoutMs: limit(options.writeTimeoutMs, 10_000, 60_000),
    handlerTimeoutMs: limit(options.handlerTimeoutMs, 30_000, 30_000),
    maxHandlers: limit(options.maxHandlers, 32, 32),
    maxReceiveBytes: limit(options.maxReceiveBytes, 256 * 1024, 256 * 1024, 2 * PARSER_RESERVATION + 1),
    maxControlFrames: limit(options.maxControlFrames, 64, 64),
    maxControlBytes: limit(options.maxControlBytes, 256 * 1024, 256 * 1024, HEADER_BYTES + 2),
    maxDataFrames: limit(options.maxDataFrames, 16, 16),
    maxDataBytes: limit(options.maxDataBytes, 1024 * 1024, 1024 * 1024, HEADER_BYTES + 3),
    maxPendingRequests: limit(options.maxPendingRequests, 32, 32),
    readChunkBytes: limit(options.readChunkBytes, 64 * 1024, 64 * 1024),
  };
}

function errorCode(error: unknown, fallback: string): string {
  return error instanceof TransportError || error instanceof ProtocolError ? error.code : fallback;
}

/**
 * Owns the socket's reader/writer; callers must not also read, write, or setEncoding.
 * recvOwnBytes counts parser/input byte-array capacities and handler frame wire
 * bytes (metadata + payload + header/id). Parsed JSON/V8 object overhead and the
 * socket/TLS/kernel buffers are separate, bounded by protocol structure/stream
 * settings rather than represented as exact heap bytes by this counter.
 * Handler frames are borrowed until the handler settles. Responses transfer to
 * the request caller; retaining frames afterwards is the business layer's budget.
 */
export class WireConnection {
  readonly signal: AbortSignal;
  private readonly controller = new AbortController();
  private readonly config: Budgets;
  private decoder: FrameDecoder | null;
  private ledger: RequestLedger | null;
  private readonly pending = new Map<bigint, PendingReply>();
  private readonly controls: WriteJob[] = [];
  private readonly data: WriteJob[] = [];
  private readonly queuedHandlers: HandlerJob[] = [];
  private readonly handlers = new Map<number, ActiveHandler>();
  private readonly respondable = new WeakSet<Frame>();
  private nextHandler = 0;
  private activeBytes = 0;
  private queuedBytes = 0;
  private input: Uint8Array | null = null;
  private inputOffset = 0;
  private controlBytes = 0;
  private dataBytes = 0;
  private controlCount = 0;
  private dataCount = 0;
  private activeWrite: WriteJob | null = null;
  private abortWritePart: ((error: Error) => void) | null = null;
  private writing = false;
  private reading = false;
  private readScheduled = false;
  private readPaused = false;
  private writerPaused = false;
  private peakReceiveBytes = HEADER_BYTES;
  private closedCode: string | null = null;
  private lateResponses = 0;
  private duplicateResponses = 0;

  constructor(private readonly socket: Duplex, private readonly role: EndpointRole, private readonly options: WireConnectionOptions) {
    this.config = budgets(options);
    this.decoder = new FrameDecoder({
      maxBytes: limit(options.maxInboundMetadataBytes, MAX_METADATA_BYTES, MAX_METADATA_BYTES, 2),
      maxPayloadBytes: limit(options.maxInboundPayloadBytes, MAX_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES),
    });
    if (socket.readableObjectMode || socket.writableObjectMode || socket.readableEncoding !== null || socket.destroyed) {
      throw new TransportError('INVALID_SOCKET');
    }
    this.signal = this.controller.signal;
    this.ledger = new RequestLedger(role, { maxPending: this.config.maxPendingRequests });
    socket.pause();
    socket.on('readable', this.onReadable);
    socket.on('end', this.onEnd);
    socket.on('error', this.onError);
    socket.on('close', this.onSocketClose);
    const keepAlive = socket as Duplex & { setKeepAlive?: (enabled: boolean, initialDelay: number) => unknown };
    try { keepAlive.setKeepAlive?.(true, 30_000); }
    catch { this.close('SOCKET_SETUP_FAILED'); }
    this.scheduleRead();
  }

  request(type: MessageType, metadata: JsonObject, options: RequestOptions = {}): Promise<Frame> {
    try {
      this.assertOpen();
      const timeoutMs = limit(options.timeoutMs, this.config.requestTimeoutMs, 60_000);
      const onResponse = options.onResponse;
      if (onResponse !== undefined && typeof onResponse !== 'function') throw new TransportError('INVALID_RESPONSE_HOOK');
      // Validate/encode and check admission before allocating a ledger entry.
      const encoded = encodeFrame({ type, flags: FrameFlag.REQUEST, requestId: this.role === 'client' ? 1n : 2n, metadata,
        ...(options.transferId === undefined ? {} : { transferId: options.transferId }),
        ...(options.offset === undefined ? {} : { offset: options.offset }),
      });
      this.checkWriteAdmission(encoded.byteLength, false);
      const id = this.ledger!.allocate(type, timeoutMs);
      const header = encoded.parts[0]!;
      new DataView(header.buffer, header.byteOffset, header.byteLength).setBigUint64(16, id, false);
      // Copy the actual wire ID, not the caller's mutable Uint8Array view.
      const transferId = header.slice(24, 40);
      return new Promise<Frame>((resolve, reject) => {
        const timer = setTimeout(() => this.expireRequests(), timeoutMs);
        this.pending.set(id, { transferId, onResponse, resolve, reject, timer, deadlineMs: performance.now() + timeoutMs });
        // No asynchronous boundary separates admission, ledger allocation and enqueue.
        void this.enqueue(encoded, false, id).catch(error => {
          if (errorCode(error, '') !== 'REQUEST_TIMEOUT') this.close(errorCode(error, 'WRITE_FAILED'));
        });
      });
    } catch (error) { return Promise.reject(error); }
  }

  respond(request: Frame, metadata: JsonObject, options: { readonly type?: MessageType; readonly transferId?: Uint8Array } = {}): Promise<void> {
    try {
      this.assertOpen();
      if (!this.respondable.has(request) || request.header.flags !== FrameFlag.REQUEST) throw new TransportError('INVALID_RESPONSE');
      const type = options.type ?? request.header.type;
      if (type !== request.header.type && type !== MessageType.ERROR) throw new TransportError('INVALID_RESPONSE');
      const encoded = encodeFrame({ type, flags: FrameFlag.RESPONSE, requestId: request.header.requestId, metadata, transferId: options.transferId ?? request.header.transferId });
      this.checkWriteAdmission(encoded.byteLength, false);
      this.respondable.delete(request);
      return this.enqueue(encoded, false);
    } catch (error) { return Promise.reject(error); }
  }

  /** payload remains borrowed until this Promise settles; never mutate it earlier. */
  event(type: MessageType, metadata: JsonObject, options: FrameOptions & { readonly payload?: Uint8Array } = {}): Promise<void> {
    try {
      this.assertOpen();
      const encoded = encodeFrame({ type, flags: FrameFlag.EVENT, requestId: 0n, metadata,
        ...(options.transferId === undefined ? {} : { transferId: options.transferId }),
        ...(options.offset === undefined ? {} : { offset: options.offset }),
        ...(options.payload === undefined ? {} : { payload: options.payload }),
      });
      const isData = type === MessageType.DATA;
      this.checkWriteAdmission(encoded.byteLength, isData);
      return this.enqueue(encoded, isData);
    } catch (error) { return Promise.reject(error); }
  }

  /** Capture this task's already parsed handlers, including those still queued.
   * Call synchronously in onResponse to preserve the response's wire boundary.
   * Later frames are excluded. Business storage must still drain its own writes.
   */
  async receiveBarrier(transferId: Uint8Array): Promise<void> {
    this.assertOpen();
    if (transferId.byteLength !== 16) throw new TransportError('INVALID_TRANSFER_ID');
    const jobs = [...this.handlers.values()].map(active => active.job).concat(this.queuedHandlers);
    const captured = jobs.filter(job => job.frame.header.transferId.every((byte, index) => byte === transferId[index]));
    await Promise.all(captured.map(job => job.done));
    this.assertOpen();
  }

  close(code = 'CONNECTION_CLOSED'): void {
    if (this.closedCode !== null) return;
    this.closedCode = code;
    const failure = new TransportError(code);
    this.controller.abort(failure);
    this.socket.off('readable', this.onReadable);
    this.socket.off('end', this.onEnd);
    this.socket.pause();
    for (const request of this.pending.values()) { clearTimeout(request.timer); request.reject(failure); }
    this.pending.clear();
    this.ledger = null;
    this.abortWritePart?.(failure);
    for (const job of [...this.controls, ...this.data, ...(this.activeWrite ? [this.activeWrite] : [])]) this.finishWrite(job, failure);
    this.controls.length = 0;
    this.data.length = 0;
    this.activeWrite = null;
    for (const handler of this.handlers.values()) { clearTimeout(handler.timer); handler.job.settle(); }
    for (const job of this.queuedHandlers) job.settle();
    this.handlers.clear();
    this.queuedHandlers.length = 0;
    this.queuedBytes = 0;
    this.activeBytes = 0;
    this.input = null;
    this.decoder = null;
    this.readPaused = false;
    this.writerPaused = false;
    this.socket.destroy();
    // A diagnostic observer cannot prevent resource cleanup or reject other users.
    try { this.options.onClose?.(code); } catch { /* observer failure is isolated */ }
  }

  stats(): {
    closed: boolean; code: string | null; pendingRequests: number; tombstones: number;
    activeHandlers: number; queuedHandlers: number; recvOwnBytes: number; peakRecvOwnBytes: number;
    controlFrames: number; controlBytes: number; dataFrames: number; dataBytes: number;
    readerPaused: boolean; writerPaused: boolean; lateResponses: number; duplicateResponses: number;
  } {
    return {
      closed: this.closedCode !== null, code: this.closedCode,
      pendingRequests: this.pending.size, tombstones: this.ledger?.tombstoneCount ?? 0,
      activeHandlers: this.handlers.size, queuedHandlers: this.queuedHandlers.length,
      recvOwnBytes: this.receiveBytes(), peakRecvOwnBytes: this.peakReceiveBytes,
      controlFrames: this.controlCount, controlBytes: this.controlBytes,
      dataFrames: this.dataCount, dataBytes: this.dataBytes,
      readerPaused: this.readPaused, writerPaused: this.writerPaused,
      lateResponses: this.lateResponses, duplicateResponses: this.duplicateResponses,
    };
  }

  private assertOpen(): void {
    if (this.closedCode !== null) throw new TransportError(this.closedCode);
  }

  private receiveBytes(): number {
    return this.activeBytes + this.queuedBytes + (this.input?.byteLength ?? 0) + (this.decoder?.allocatedBytes ?? 0);
  }

  private measureReceive(): void {
    const bytes = this.receiveBytes();
    this.peakReceiveBytes = Math.max(this.peakReceiveBytes, bytes);
    if (bytes > this.config.maxReceiveBytes) throw new TransportError('RECEIVE_LIMIT');
  }

  private readonly onReadable = (): void => { this.scheduleRead(); };
  private readonly onError = (): void => { this.close('SOCKET_ERROR'); };
  private readonly onSocketClose = (): void => {
    this.close('SOCKET_CLOSED');
    this.socket.off('error', this.onError);
    this.socket.off('close', this.onSocketClose);
  };
  private readonly onEnd = (): void => {
    if (this.closedCode !== null) return;
    try { this.decoder?.end(); this.close('PEER_ENDED'); }
    catch (error) { this.close(errorCode(error, 'TRUNCATED_FRAME')); }
  };

  private scheduleRead(): void {
    if (this.closedCode !== null || this.readScheduled) return;
    this.readScheduled = true;
    defer(() => { this.readScheduled = false; this.readFrames(); });
  }

  private readFrames(): void {
    if (this.closedCode !== null || this.reading || !this.decoder) return;
    this.reading = true;
    this.readPaused = false;
    try {
      let frames = 0;
      while (this.closedCode === null && frames < 64) {
        if (this.queuedHandlers.length >= MAX_QUEUED_HANDLERS) { this.readPaused = true; break; }
        if (!this.input) {
          const available = this.config.maxReceiveBytes - this.activeBytes - this.queuedBytes - PARSER_RESERVATION;
          if (available < 1) { this.readPaused = true; break; }
          const count = Math.min(this.config.readChunkBytes, available, this.socket.readableLength);
          if (count < 1) { this.socket.read(0); break; }
          const chunk: unknown = this.socket.read(count);
          if (chunk === null) break;
          if (!(chunk instanceof Uint8Array) || chunk.byteLength > count) throw new TransportError('INVALID_SOCKET_DATA');
          // Own an exact-size buffer, not a subview retaining an oversized stream slab.
          this.input = Uint8Array.from(chunk);
          this.inputOffset = 0;
          this.measureReceive();
        }
        if (this.receiveBytes() + PARSER_RESERVATION - this.decoder!.allocatedBytes > this.config.maxReceiveBytes) {
          this.readPaused = true;
          break;
        }
        const step = this.decoder!.consume(this.input.subarray(this.inputOffset));
        if (step.consumed < 1 || step.consumed > this.input.byteLength - this.inputOffset) throw new TransportError('INVALID_DECODER_PROGRESS');
        this.inputOffset += step.consumed;
        if (this.inputOffset === this.input.byteLength) { this.input = null; this.inputOffset = 0; }
        if (step.status === 'frame') { frames++; this.acceptFrame(step.frame); }
        this.measureReceive();
      }
      if (frames === 64 && !this.readPaused) this.scheduleRead();
    } catch (error) { this.close(errorCode(error, 'READ_FAILED')); }
    finally { this.reading = false; }
  }

  private acceptFrame(frame: Frame): void {
    if (frame.header.flags === FrameFlag.RESPONSE) {
      const result = this.ledger!.acceptResponse(frame.header);
      if (result.status !== 'matched') {
        if (result.status === 'late') this.lateResponses++;
        else this.duplicateResponses++;
        return;
      }
      const waiter = this.pending.get(result.request.requestId);
      if (!waiter) throw new TransportError('UNEXPECTED_RESPONSE');
      const begin = (result.request.type === MessageType.UPLOAD_BEGIN || result.request.type === MessageType.DOWNLOAD_BEGIN)
        && frame.header.type !== MessageType.ERROR;
      if (begin ? frame.header.transferId.every(byte => byte === 0)
        : frame.header.transferId.some((byte, index) => byte !== waiter.transferId[index])) {
        throw new TransportError('UNEXPECTED_RESPONSE');
      }
      // Keep this waiter registered until the hook succeeds: close() must still
      // reject it if the hook throws, returns a thenable, or closes the wire.
      if (waiter.onResponse) {
        let outcome: unknown;
        let then: unknown;
        try {
          outcome = waiter.onResponse(frame);
          if (outcome !== null && (typeof outcome === 'object' || typeof outcome === 'function')) {
            then = (outcome as { then?: unknown }).then;
          }
        } catch { throw new TransportError('RESPONSE_HOOK_FAILED'); }
        if (typeof then === 'function') {
          // Rejected async callbacks must not become unhandled rejections after
          // the invalid hook has already caused synchronous connection closure.
          void Promise.resolve(outcome).catch(() => undefined);
          throw new TransportError('ASYNC_RESPONSE_HOOK');
        }
      }
      if (this.closedCode !== null) return;
      this.pending.delete(result.request.requestId);
      clearTimeout(waiter.timer);
      waiter.resolve(frame);
      return;
    }
    if (frame.header.flags === FrameFlag.REQUEST) {
      this.ledger!.acceptRequest(frame.header);
      this.respondable.add(frame);
    }
    let settle!: () => void;
    const done = new Promise<void>(resolve => { settle = resolve; });
    const job: HandlerJob = { frame, bytes: HEADER_BYTES + 16 + frame.header.metadataLength + frame.header.payloadLength, done, settle };
    if (this.handlers.size < this.config.maxHandlers) this.startHandler(job);
    else { this.queuedHandlers.push(job); this.queuedBytes += job.bytes; }
  }

  private startHandler(job: HandlerJob): void {
    const id = ++this.nextHandler;
    const timer = setTimeout(() => this.close('HANDLER_TIMEOUT'), this.config.handlerTimeoutMs);
    this.handlers.set(id, { job, timer });
    this.activeBytes += job.bytes;
    const handler = job.frame.header.flags === FrameFlag.REQUEST ? this.options.onRequest : this.options.onEvent;
    try {
      if (!handler) throw new TransportError('UNHANDLED_EVENT');
      void Promise.resolve(handler(job.frame, this)).then(
        () => this.finishHandler(id),
        () => this.close('HANDLER_FAILED'),
      );
    } catch { this.close('HANDLER_FAILED'); }
  }

  private finishHandler(id: number): void {
    const active = this.handlers.get(id);
    if (!active || this.closedCode !== null) return;
    clearTimeout(active.timer);
    this.handlers.delete(id);
    this.activeBytes -= active.job.bytes;
    active.job.settle();
    while (this.handlers.size < this.config.maxHandlers && this.queuedHandlers.length && this.closedCode === null) {
      const next = this.queuedHandlers.shift()!;
      this.queuedBytes -= next.bytes;
      this.startHandler(next);
    }
    this.scheduleRead();
  }

  private checkWriteAdmission(bytes: number, data: boolean): void {
    this.assertOpen();
    if (data
      ? this.dataCount >= this.config.maxDataFrames || this.dataBytes + bytes > this.config.maxDataBytes
      : this.controlCount >= this.config.maxControlFrames || this.controlBytes + bytes > this.config.maxControlBytes) {
      throw new TransportError('WRITE_QUEUE_FULL');
    }
  }

  private enqueue(encoded: EncodedFrame, data: boolean, requestId?: bigint): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const job: WriteJob = {
        encoded, bytes: encoded.byteLength, data, resolve, reject,
        timer: null, settled: false, started: false, ...(requestId === undefined ? {} : { requestId }),
      };
      job.timer = setTimeout(() => this.close('WRITE_TIMEOUT'), this.config.writeTimeoutMs);
      if (data) { this.data.push(job); this.dataCount++; this.dataBytes += job.bytes; }
      else { this.controls.push(job); this.controlCount++; this.controlBytes += job.bytes; }
      if (!this.writing) {
        this.writing = true;
        queueMicrotask(() => { void this.flushWrites(); });
      }
    });
  }

  private async flushWrites(): Promise<void> {
    try {
      while (this.closedCode === null) {
        const job = this.controls.shift() ?? this.data.shift();
        if (!job) break;
        job.started = true;
        this.activeWrite = job;
        for (const part of job.encoded!.parts) if (part.byteLength) await this.writePart(part);
        this.finishWrite(job);
        this.activeWrite = null;
      }
    } catch (error) { this.close(errorCode(error, 'WRITE_FAILED')); }
    finally { this.writing = false; }
  }

  private writePart(part: Uint8Array): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      let callbackDone = false;
      let needsDrain: boolean | undefined;
      let drained = false;
      let settled = false;
      const finish = (error?: Error): void => {
        if (settled || (!error && (!callbackDone || needsDrain === undefined || (needsDrain && !drained)))) return;
        settled = true;
        this.socket.off('drain', drain);
        this.abortWritePart = null;
        this.writerPaused = false;
        if (error) reject(error); else resolve();
      };
      const drain = (): void => { drained = true; finish(); };
      this.abortWritePart = error => finish(error);
      this.socket.on('drain', drain);
      try {
        needsDrain = !this.socket.write(part, error => {
          callbackDone = true;
          if (error) finish(new TransportError('WRITE_FAILED')); else finish();
        });
        this.writerPaused = needsDrain && !drained;
        finish();
      } catch { finish(new TransportError('WRITE_FAILED')); }
    });
  }

  private finishWrite(job: WriteJob, error?: Error): void {
    if (job.settled) return;
    job.settled = true;
    if (job.timer) clearTimeout(job.timer);
    job.timer = null;
    job.encoded = null;
    if (job.data) { this.dataCount--; this.dataBytes -= job.bytes; }
    else { this.controlCount--; this.controlBytes -= job.bytes; }
    if (error) job.reject(error); else job.resolve();
  }

  private expireRequests(): void {
    if (!this.ledger || this.closedCode !== null) return;
    for (const expired of this.ledger.expire()) {
      const waiting = this.pending.get(expired.requestId);
      if (!waiting) continue;
      this.pending.delete(expired.requestId);
      clearTimeout(waiting.timer);
      const error = new TransportError('REQUEST_TIMEOUT');
      waiting.reject(error);
      // A timed-out request still waiting to start must not perform a later action.
      const index = this.controls.findIndex(job => job.requestId === expired.requestId && !job.started);
      if (index >= 0) this.finishWrite(this.controls.splice(index, 1)[0]!, error);
    }
    // A timer can fire fractionally before performance.now() reaches its deadline.
    // Rearm remaining entries so no request loses its only expiration callback.
    for (const [id, request] of this.pending) {
      clearTimeout(request.timer);
      const timer = setTimeout(() => this.expireRequests(), Math.max(1, Math.ceil(request.deadlineMs - performance.now())));
      this.pending.set(id, { ...request, timer });
    }
  }
}
