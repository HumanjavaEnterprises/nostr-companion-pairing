import { describe, expect, it } from 'vitest';
import {
  createApprovalRequest,
  createApprovalResponse,
  createReplayState,
  createWakePayload,
  generateSecretKey,
  getConversationKey,
  getPublicKey,
  hashApprovalRequest,
  nip44Encrypt,
  canonicalJson,
  openApprovalRequest,
  recordOnce,
  pruneReplayState,
  signEvent,
  verifyApprovalResponse,
  KINDS,
  PROTO_TAG,
} from '../src/index.js';
import { T0, expectCode, newActors, pair } from './helpers.js';

const NOW = T0 + 100;

function setup() {
  const a = newActors();
  const paired = pair(a);
  const req = createApprovalRequest({
    paired,
    deviceSecretKey: a.device,
    method: 'nip44_decrypt',
    origin: 'https://app.example.com',
    summary: 'Decrypt a direct message from alice',
    paramsHash: 'cd'.repeat(32),
    now: NOW,
  });
  return { a, paired, req };
}

describe('approval round trip', () => {
  it('approve flows end to end', () => {
    const { a, paired, req } = setup();
    const opened = openApprovalRequest({ paired, approverSecretKey: a.approver, event: req.event, replay: createReplayState(), now: NOW + 1 });
    expect(opened.request).toEqual(req.request);
    expect(opened.requestHash).toBe(req.requestHash);
    const resp = createApprovalResponse({ paired, approverSecretKey: a.approver, request: opened.request, decision: 'approve', now: NOW + 2 });
    const v = verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: resp.event, replay: createReplayState(), now: NOW + 3 });
    expect(v.decision).toBe('approve');
    expect(v.response.requestHash).toBe(req.requestHash);
  });

  it('deny flows end to end', () => {
    const { a, paired, req } = setup();
    const resp = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'deny', now: NOW + 2 });
    const v = verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: resp.event, replay: createReplayState(), now: NOW + 3 });
    expect(v.decision).toBe('deny');
  });

  it('request content is encrypted (summary and origin not visible on the relay)', () => {
    const { req, paired } = setup();
    expect(req.event.content).not.toContain('alice');
    expect(req.event.content).not.toContain('example.com');
    expect(req.event.tags).toEqual([[...PROTO_TAG], ['p', paired.record.approverPubkey]]);
  });
});

describe('replay protection', () => {
  it('the approver refuses the same request twice', () => {
    const { a, paired, req } = setup();
    const first = openApprovalRequest({ paired, approverSecretKey: a.approver, event: req.event, replay: createReplayState(), now: NOW + 1 });
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: req.event, replay: first.replay, now: NOW + 2 }), 'REPLAY');
  });

  it('the device accepts one response per request', () => {
    const { a, paired, req } = setup();
    const resp = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'approve', now: NOW + 2 });
    const v = verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: resp.event, replay: createReplayState(), now: NOW + 3 });
    expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: resp.event, replay: v.replay, now: NOW + 4 }), 'REPLAY');
  });

  it('an old approval cannot satisfy a new request', () => {
    const { a, paired, req } = setup();
    const resp = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'approve', now: NOW + 2 });
    const second = createApprovalRequest({ paired, deviceSecretKey: a.device, method: 'nip44_decrypt', origin: 'https://app.example.com', summary: 'Decrypt a direct message from alice', paramsHash: 'cd'.repeat(32), now: NOW + 10 });
    expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: second.request, event: resp.event, replay: createReplayState(), now: NOW + 11 }), 'REQUEST_MISMATCH');
  });

  it('ledger is pure and prunes expired entries', () => {
    const s0 = createReplayState();
    const s1 = recordOnce(s0, 'k', 10, 0);
    expect(s0.seen).toEqual({});
    expect(() => recordOnce(s1, 'k', 10, 5)).toThrow();
    expect(recordOnce(s1, 'k', 30, 11).seen.k).toBe(30);
    expect(pruneReplayState(s1, 11).seen).toEqual({});
  });
});

describe('expiry', () => {
  it('approver refuses an expired request and cannot approve it', () => {
    const { a, paired, req } = setup();
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: req.event, replay: createReplayState(), now: req.request.expiresAt + 1 }), 'EXPIRED');
    expectCode(() => createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'approve', now: req.request.expiresAt + 1 }), 'EXPIRED');
  });

  it('device refuses an approval that arrives after expiry, but honours a late deny', () => {
    const { a, paired, req } = setup();
    const ok = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'approve', now: NOW + 2 });
    expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: ok.event, replay: createReplayState(), now: req.request.expiresAt + 1 }), 'EXPIRED');
    const deny = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'deny', now: req.request.expiresAt + 5 });
    expect(verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: deny.event, replay: createReplayState(), now: req.request.expiresAt + 6 }).decision).toBe('deny');
  });

  it('refuses requests from the future and bad TTLs', () => {
    const { a, paired, req } = setup();
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: req.event, replay: createReplayState(), now: NOW - 1000 }), 'NOT_YET_VALID');
    expectCode(() => createApprovalRequest({ paired, deviceSecretKey: a.device, method: 'm', origin: 'https://x.example', summary: 's', ttlSeconds: 100000 }), 'MALFORMED');
  });
});

describe('wrong device / wrong approver', () => {
  it('approver rejects requests from a non-paired device key', () => {
    const { a, paired } = setup();
    const intruder = generateSecretKey();
    const content = nip44Encrypt('{}', getConversationKey(intruder, paired.record.approverPubkey));
    const ev = signEvent({ kind: KINDS.APPROVAL_REQUEST, created_at: NOW, tags: [[...PROTO_TAG], ['p', paired.record.approverPubkey]], content }, intruder);
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: ev, replay: createReplayState(), now: NOW }), 'WRONG_SENDER');
  });

  it('device rejects responses from a non-paired approver', () => {
    const { a, paired, req } = setup();
    const otherApprover = generateSecretKey();
    const other = pair({ ...a, approver: otherApprover });
    const fakeResp = createApprovalResponse({ paired: other, approverSecretKey: otherApprover, request: { ...req.request, pairingId: other.record.pairingId }, decision: 'approve', now: NOW + 1 });
    expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: fakeResp.event, replay: createReplayState(), now: NOW + 2 }), 'WRONG_SENDER');
  });

  it('wrong local keys are refused', () => {
    const { a, paired, req } = setup();
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.device, event: req.event, replay: createReplayState(), now: NOW }), 'WRONG_RECIPIENT');
    expectCode(() => createApprovalRequest({ paired, deviceSecretKey: a.approver, method: 'm', origin: 'https://x.example', summary: 's' }), 'WRONG_SENDER');
    expectCode(() => createApprovalResponse({ paired, approverSecretKey: a.device, request: req.request, decision: 'approve' }), 'WRONG_SENDER');
  });

  it('a request for another pairing of the same keys is refused', () => {
    const { a, paired } = setup();
    const sibling = pair(a);
    const r = createApprovalRequest({ paired: sibling, deviceSecretKey: a.device, method: 'm', origin: 'https://x.example', summary: 's', now: NOW });
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: r.event, replay: createReplayState(), now: NOW }), 'PAIRING_MISMATCH');
  });
});

describe('tampering and request-hash binding', () => {
  it('a response is bound to the exact request (changed summary, origin, paramsHash)', () => {
    const { a, paired, req } = setup();
    const resp = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'approve', now: NOW + 2 });
    for (const changed of [{ summary: 'Something else' }, { origin: 'https://evil.example' }, { paramsHash: 'ef'.repeat(32) }, { method: 'pay_invoice' }]) {
      expectCode(
        () => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: { ...req.request, ...changed }, event: resp.event, replay: createReplayState(), now: NOW + 3 }),
        'REQUEST_MISMATCH',
      );
    }
  });

  it('a forged response with a correct shape but a different hash is refused', () => {
    const { a, paired, req } = setup();
    const body = { v: 3, type: 'approval-response', pairingId: paired.record.pairingId, requestId: req.request.id, requestHash: '00'.repeat(32), decision: 'approve', respondedAt: NOW + 1 };
    const ck = getConversationKey(a.approver, paired.record.devicePubkey);
    const ev = signEvent({ kind: KINDS.APPROVAL_RESPONSE, created_at: NOW + 1, tags: [[...PROTO_TAG], ['p', paired.record.devicePubkey]], content: nip44Encrypt(canonicalJson(body), ck) }, a.approver);
    expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: ev, replay: createReplayState(), now: NOW + 2 }), 'REQUEST_MISMATCH');
    expect(hashApprovalRequest(req.request)).toBe(req.requestHash);
  });

  it('tampered events fail signature checks', () => {
    const { a, paired, req } = setup();
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: { ...req.event, created_at: NOW + 9 }, replay: createReplayState(), now: NOW }), 'BAD_SIGNATURE');
    const resp = createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'deny', now: NOW + 2 });
    expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: { ...resp.event, tags: [['p', getPublicKey(generateSecretKey())]] }, replay: createReplayState(), now: NOW + 3 }), 'BAD_SIGNATURE');
  });
});

describe('malformed input', () => {
  function sendRaw(a: ReturnType<typeof setup>['a'], paired: ReturnType<typeof setup>['paired'], body: unknown) {
    const ck = getConversationKey(a.device, paired.record.approverPubkey);
    const ev = signEvent({ kind: KINDS.APPROVAL_REQUEST, created_at: NOW, tags: [[...PROTO_TAG], ['p', paired.record.approverPubkey]], content: nip44Encrypt(typeof body === 'string' ? body : JSON.stringify(body), ck) }, a.device);
    return () => openApprovalRequest({ paired, approverSecretKey: a.approver, event: ev, replay: createReplayState(), now: NOW });
  }

  it('rejects non-JSON, extra fields, missing fields and bad values', () => {
    const { a, paired, req } = setup();
    expectCode(sendRaw(a, paired, 'not json'), 'MALFORMED');
    expectCode(sendRaw(a, paired, [1, 2]), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, extra: true }), 'MALFORMED');
    const { nonce: _n, ...missing } = req.request;
    expectCode(sendRaw(a, paired, missing), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, method: 'Bad Method' }), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, origin: 'javascript alert(1)' }), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, summary: 'x'.repeat(281) }), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, summary: 'pay ‮evil' }), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, expiresAt: req.request.createdAt }), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, createdAt: 1.5 }), 'MALFORMED');
    expectCode(sendRaw(a, paired, { ...req.request, v: 2 }), 'MALFORMED');
  });

  it('rejects events with duplicate or missing p tags', () => {
    const { a, paired } = setup();
    const ev = signEvent({ kind: KINDS.APPROVAL_REQUEST, created_at: NOW, tags: [[...PROTO_TAG]], content: 'x' }, a.device);
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: ev, replay: createReplayState(), now: NOW }), 'MALFORMED');
    expectCode(() => openApprovalRequest({ paired, approverSecretKey: a.approver, event: 'nope', replay: createReplayState(), now: NOW }), 'MALFORMED');
  });

  it('rejects invalid decisions', () => {
    const { a, paired, req } = setup();
    expectCode(() => createApprovalResponse({ paired, approverSecretKey: a.approver, request: req.request, decision: 'maybe' as never, now: NOW }), 'MALFORMED');
  });
});

describe('wake payload', () => {
  it('carries no request content', () => {
    const w = createWakePayload();
    expect(JSON.parse(w).type).toBe('wake');
  });
});

describe('single approver', () => {
  it('createApprovalRequest returns one event, addressed to the approver', () => {
    const { paired, req } = setup();
    expect(Object.keys(req).sort()).toEqual(['event', 'request', 'requestHash']);
    expect(req.event.tags).toContainEqual(['p', paired.record.approverPubkey]);
  });

  it('a response signed by any other key is WRONG_SENDER', () => {
    const { a, paired, req } = setup();
    for (const k of [generateSecretKey(), a.identity, a.device]) {
      const body = { v: 3, type: 'approval-response', pairingId: paired.record.pairingId, requestId: req.request.id, requestHash: req.requestHash, decision: 'approve', respondedAt: NOW + 1 };
      const ev = signEvent({ kind: KINDS.APPROVAL_RESPONSE, created_at: NOW + 1, tags: [[...PROTO_TAG], ['p', paired.record.devicePubkey]], content: nip44Encrypt(canonicalJson(body), getConversationKey(k, getPublicKey(a.device) === getPublicKey(k) ? paired.record.approverPubkey : paired.record.devicePubkey)) }, k);
      expectCode(() => verifyApprovalResponse({ paired, deviceSecretKey: a.device, request: req.request, event: ev, replay: createReplayState(), now: NOW + 2 }), 'WRONG_SENDER');
    }
  });
});
