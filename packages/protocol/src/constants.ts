export const MAGIC = 'SFT1';
export const VERSION = 1;
export const HEADER_BYTES = 48;
export const MAX_METADATA_BYTES = 16 * 1024;
export const MAX_PAYLOAD_BYTES = 64 * 1024;
export const MAX_FRAME_BYTES = HEADER_BYTES + MAX_METADATA_BYTES + MAX_PAYLOAD_BYTES;
export const MAX_JSON_DEPTH = 16;
export const MAX_JSON_NODES = 2048;
export const MAX_UINT64 = (1n << 64n) - 1n;

export const MessageType = {
  HELLO: 0x01,
  AUTH_PASSWORD: 0x02,
  AUTH_KEY_BEGIN: 0x03,
  AUTH_KEY_PROOF: 0x04,
  LIST: 0x10,
  FILE_CONTROL: 0x11,
  UPLOAD_BEGIN: 0x20,
  DOWNLOAD_BEGIN: 0x21,
  DATA: 0x22,
  CHECKPOINT: 0x23,
  WINDOW: 0x24,
  FINISH: 0x25,
  RECEIPT: 0x26,
  TASK_STATUS: 0x30,
  TASK_LIST: 0x31,
  PAUSE: 0x32,
  RESUME: 0x33,
  CANCEL: 0x34,
  PING: 0x40,
  GOAWAY: 0x41,
  LOGOUT: 0x42,
  TASK_EVENT: 0x43,
  ERROR: 0x7f,
} as const;

export type MessageType = (typeof MessageType)[keyof typeof MessageType];

export const FrameFlag = { REQUEST: 0, RESPONSE: 1, EVENT: 2 } as const;
export type FrameFlag = (typeof FrameFlag)[keyof typeof FrameFlag];

const knownTypes = new Set<number>(Object.values(MessageType));
const streamTypes = new Set<number>([
  MessageType.DATA, MessageType.CHECKPOINT, MessageType.WINDOW, MessageType.TASK_EVENT,
]);

export function isMessageType(value: number): value is MessageType {
  return knownTypes.has(value);
}

export function isStreamType(value: number): boolean {
  return streamTypes.has(value);
}

export function isRequestType(value: number): value is MessageType {
  return isMessageType(value) && !isStreamType(value) && value !== MessageType.ERROR;
}
