/** Tag helpers shared by every verifier. */
import { fail } from './errors.js';
import { PROTO_TAG, type NostrEvent } from './types.js';

export function protoTag(): string[] {
  return [...PROTO_TAG];
}

/** Exactly one `proto` tag equal to PROTO_TAG. Checked before any decrypt or parse. */
export function checkProto(e: NostrEvent): void {
  const t = e.tags.filter((x) => x[0] === 'proto');
  if (t.length !== 1 || t[0].length !== PROTO_TAG.length || t[0].some((v, i) => v !== PROTO_TAG[i])) {
    fail('WRONG_PROTOCOL', 'missing or unsupported protocol tag');
  }
}

export function singleTag(e: NostrEvent, name: string): string {
  const tags = e.tags.filter((t) => t[0] === name);
  if (tags.length !== 1 || tags[0].length < 2) fail('MALFORMED', `expected exactly one "${name}" tag`);
  return tags[0][1];
}

/** Verify kind then protocol tag, in that order. */
export function checkKindAndProto(e: NostrEvent, kind: number, what: string): void {
  if (e.kind !== kind) fail('WRONG_KIND', `not a ${what}`);
  checkProto(e);
}
