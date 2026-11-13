import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { TransferClient } from '../packages/client/src/transfers.js';
import type { AuthenticatedTransferChannel, TransferSession } from '../packages/client/src/session.js';
import { createErrorMetadata, createSuccessMetadata, EMPTY_SHA256, MessageType, type Frame, type JsonObject,
  type UploadTaskSnapshot } from '../packages/protocol/src/index.js';

function task(): UploadTaskSnapshot {
  return { transferId: randomUUID(), clientOperationId: randomUUID(), direction: 'upload', dirId: randomUUID(), name: 'source.bin',
    state: 'PAUSED', taskRevision: '3', durableOffset: '0', durablePrefixSha256: EMPTY_SHA256, size: '0', sha256: EMPTY_SHA256,
    leaseEpoch: '1', createdAtMs: 1, updatedAtMs: 2, expiresAtMs: 86400001, error: null, file: null, reservation: 'HELD' };
}
function frame(type: Frame['header']['type'], metadata: JsonObject, transferId?: string): Frame {
  return { header: { type, flags: 1, requestId: 1n, transferId: transferId ? Buffer.from(transferId.replaceAll('-', ''), 'hex') : new Uint8Array(16),
    offset: 0n, metadataLength: Buffer.byteLength(JSON.stringify(metadata)), payloadLength: 0 }, metadata, payload: new Uint8Array() };
}
function fixture(reply: (type: Frame['header']['type'], input: JsonObject, call: number) => Frame, resume = true) {
  let calls = 0, acquisitions = 0, closed: string | null = null;
  const controller = new AbortController();
  const channel: AuthenticatedTransferChannel = { connectionId: randomUUID(), userId: randomUUID(), signal: controller.signal, resume,
    request: async (type, input) => reply(type, input, ++calls), event: async () => assert.fail('Discovery cannot send DATA or credit'),
    close: code => { closed = code; controller.abort(); } };
  const session: TransferSession = { acquireTransferChannel: () => { acquisitions++; return channel; }, attachTransferHandler: () => () => undefined };
  const client = new TransferClient(session);
  return { client, get calls() { return calls; }, get acquisitions() { return acquisitions; }, get closed() { return closed; } };
}

test('task discovery pages on one authenticated channel and never creates DATA routes', async t => {
  const first = task(), second = task();
  const f = fixture((type, input, call) => {
    assert.equal(type, MessageType.TASK_LIST); assert.equal(input.limit, 20); assert.equal(input.cursor, call === 1 ? undefined : 'next');
    return frame(type, { ...createSuccessMetadata(), tasks: [call === 1 ? first : second], nextCursor: call === 1 ? 'next' : null });
  }); t.after(() => f.client.close());
  assert.deepEqual(await f.client.listTasks(), [first, second]); assert.equal(f.acquisitions, 1); assert.equal(f.client.stats().routes, 0);
});
for (const repeated of ['task', 'cursor']) {
  test(`task discovery rejects a repeated ${repeated} and closes the untrusted channel`, async t => {
    const original = task();
    const f = fixture((type, _input, call) => frame(type, { ...createSuccessMetadata(),
      tasks: repeated === 'task' ? [original] : [], nextCursor: repeated === 'cursor' ? 'same' : `page${call}` }));
    t.after(() => f.client.close());
    await assert.rejects(f.client.listTasks(), { code: 'BAD_FRAME' }); assert.equal(f.closed, 'BAD_FRAME'); assert.equal(f.calls, 2);
  });
}
test('task discovery stops after fifty pages with an explicit limit error', async t => {
  const f = fixture((type, _input, call) => frame(type, { ...createSuccessMetadata(), tasks: [], nextCursor: `page${call}` }));
  t.after(() => f.client.close());
  await assert.rejects(f.client.listTasks(), { code: 'TASK_LIST_LIMIT' }); assert.equal(f.calls, 50); assert.equal(f.closed, null);
});
for (const action of ['taskStatus', 'cancelStoredTask'] as const) {
  test(`${action} rejects a different task binding and closes the channel`, async t => {
    const wrong = task();
    const f = fixture(type => frame(type, { ...createSuccessMetadata(), task: wrong }, wrong.transferId)); t.after(() => f.client.close());
    await assert.rejects(f.client[action](randomUUID()), { code: 'BAD_FRAME' }); assert.equal(f.closed, 'BAD_FRAME');
  });
  test(`${action} preserves a business denial without closing the channel`, async t => {
    const f = fixture(() => frame(MessageType.ERROR, createErrorMetadata({ code: 'RESOURCE_NOT_FOUND', message: 'unavailable', retryable: false })));
    t.after(() => f.client.close());
    await assert.rejects(f.client[action](randomUUID()), { code: 'RESOURCE_NOT_FOUND' }); assert.equal(f.closed, null);
  });
}
test('stored cancellation is disabled unless resume was negotiated', async t => {
  const f = fixture(() => assert.fail('No cancellation request is authorized'), false); t.after(() => f.client.close());
  await assert.rejects(f.client.cancelStoredTask(randomUUID()), { code: 'RESUME_DISABLED' }); assert.equal(f.calls, 0);
});
