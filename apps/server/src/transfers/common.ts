import type { Principal } from '../db/types.js';
import type { WireConnection } from '../../../../packages/transport/src/connection.js';
import { createErrorMetadata, type Frame, type TaskSnapshot } from '../../../../packages/protocol/src/index.js';

export interface TransferPeer {
  connectionId: string;
  wire: WireConnection;
  principal(): Principal | null;
  /** True only after both endpoints explicitly negotiated resume. */
  resume?: boolean;
}
export const terminal = (task: TaskSnapshot): boolean => ['COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'].includes(task.state);
export const bytes = (id: string): Buffer => Buffer.from(id.replaceAll('-', ''), 'hex');
/** Internal routing only; protocol IDs and credit UUIDs remain separate. */
export const leaseKey = (transferId: string, connectionId: string, leaseEpoch: string): string => `${transferId}:${connectionId}:${leaseEpoch}`;
export function idOf(frame: Frame): string {
  const hex = Buffer.from(frame.header.transferId).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
export function codeOf(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'TRANSFER_FAILED';
}
const messages: Record<string, string> = {
  NAME_CONFLICT: '目标目录已有同名条目，请更换文件名。', QUOTA_EXCEEDED: '账号可用空间不足。',
  STORAGE_BUDGET_EXCEEDED: '服务器存储预算不足。', DISK_FULL: '服务器磁盘可用空间不足。',
  WAL_LIMIT: '服务器暂时停止接收新上传，请联系维护者处理后重试。',
  AUDIT_LIMIT: '服务器审计空间不足，请联系维护者处理后重试。',
  AUDIT_RECOVERY_REQUIRED: '服务器审计需要维护，请联系维护者处理后重试。',
  AUDIT_UNAVAILABLE: '服务器暂时无法保存审计，请联系维护者处理后重试。',
  AUDIT_WRITE_FAILED: '服务器未能保存审计，操作未完成。',
  TASK_LIMIT: '进行中的任务过多，请等待任务完成。', RESOURCE_NOT_FOUND: '目标不存在或无权访问。',
  AUTH_REQUIRED: '身份已失效，请重新登录。', HASH_MISMATCH: '文件完整性检查未通过。',
  SIZE_MISMATCH: '文件长度与声明不一致。', CANCELLED: '任务已取消。',
  CONNECTION_CLOSED: '连接中断，当前阶段需要从头重试。', SERVER_RESTARTED: '服务器已重启，请从头重试。',
};
export function transferError(code: string) {
  return createErrorMetadata({ code, message: messages[code] ?? '任务未完成，请检查状态后重试。',
    retryable: ['TASK_LIMIT', 'DB_QUEUE_FULL', 'HASH_QUEUE_FULL'].includes(code) });
}

/** Abort reasons are transport facts; authentication/protocol rejection must stay terminal. */
export function disconnectCode(peer: TransferPeer): string {
  return codeOf(peer.wire.signal.reason) === 'TRANSFER_FAILED' ? 'CONNECTION_CLOSED' : codeOf(peer.wire.signal.reason);
}
export const interruption = (code: string): boolean => ['CONNECTION_CLOSED', 'SOCKET_CLOSED', 'SOCKET_ERROR', 'PEER_ENDED',
  'WRITE_FAILED', 'WRITE_TIMEOUT', 'READ_FAILED', 'HEARTBEAT_TIMEOUT', 'SERVER_SHUTDOWN', 'TRANSFER_TIMEOUT'].includes(code);
export const uncertain = (code: string): boolean => ['DB_BUSY', 'DB_QUEUE_FULL', 'DB_UNAVAILABLE', 'EIO', 'ENOSPC',
  'STORAGE_UNAVAILABLE', 'HASH_TIMEOUT', 'HASH_QUEUE_FULL'].includes(code);
