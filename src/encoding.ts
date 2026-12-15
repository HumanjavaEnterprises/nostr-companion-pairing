/**
 * Small encoding helpers: hex, base64, canonical JSON, strict field checks.
 */
import { bytesToHex, hexToBytes as nobleHexToBytes } from '@noble/hashes/utils.js';
import { fail } from './errors.js';

export { bytesToHex };

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
    fail('MALFORMED', 'expected lowercase hex');
  }
  return nobleHexToBytes(hex);
}

export function isHex64(v: unknown): v is string {
  return typeof v === 'string' && HEX64.test(v);
}

export function isHex128(v: unknown): v is string {
  return typeof v === 'string' && HEX128.test(v);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function base64ToBytes(b64: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    fail('MALFORMED', 'invalid base64');
  }
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/**
 * Deterministic JSON: object keys sorted, no whitespace. Only plain objects,
 * arrays, strings, finite numbers, booleans and null are allowed.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) fail('MALFORMED', 'non-finite number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
  }
  return fail('MALFORMED', `unsupported JSON value of type ${typeof value}`);
}

export function parseJsonObject(text: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    fail('MALFORMED', 'content is not JSON');
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) fail('MALFORMED', 'expected a JSON object');
  return v as Record<string, unknown>;
}

/** Reject unknown or missing keys: the object must have exactly `allowed` (optional ones may be absent). */
export function assertExactKeys(obj: Record<string, unknown>, required: string[], optional: string[] = []): void {
  for (const k of required) if (!(k in obj)) fail('MALFORMED', `missing field "${k}"`);
  const all = new Set([...required, ...optional]);
  for (const k of Object.keys(obj)) if (!all.has(k)) fail('MALFORMED', `unexpected field "${k}"`);
}

export function assertInt(v: unknown, name: string, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min || v > max) {
    fail('MALFORMED', `"${name}" must be an integer in [${min}, ${max}]`);
  }
  return v;
}

export function assertString(v: unknown, name: string, maxLen: number, pattern?: RegExp): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > maxLen) {
    fail('MALFORMED', `"${name}" must be a non-empty string of at most ${maxLen} chars`);
  }
  if (pattern && !pattern.test(v)) fail('MALFORMED', `"${name}" has an invalid format`);
  // Reject control characters (incl. bidi overrides) in anything a human will read.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f‪-‮⁦-⁩]/.test(v)) {
    fail('MALFORMED', `"${name}" contains control characters`);
  }
  return v;
}

export function assertHex64(v: unknown, name: string): string {
  if (!isHex64(v)) fail('MALFORMED', `"${name}" must be 64 lowercase hex chars`);
  return v;
}

const RELAY = /^wss?:\/\/[^\s/?#]+(\/[^\s?#]*)?$/;

export function assertRelays(v: unknown): string[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > 8) fail('MALFORMED', 'relays must be 1..8 URLs');
  for (const r of v) assertString(r, 'relay', 256, RELAY);
  if (new Set(v).size !== v.length) fail('MALFORMED', 'duplicate relay');
  return [...(v as string[])];
}
