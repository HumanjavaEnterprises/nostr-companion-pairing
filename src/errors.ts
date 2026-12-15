/**
 * Error type for every rejection in this library. Callers branch on `code`,
 * never on the message text.
 */
export type PairingErrorCode =
  | 'MALFORMED'
  | 'BAD_SIGNATURE'
  | 'WRONG_KIND'
  | 'WRONG_PROTOCOL'
  | 'WRONG_SENDER'
  | 'WRONG_RECIPIENT'
  | 'DECRYPT_FAILED'
  | 'EXPIRED'
  | 'NOT_YET_VALID'
  | 'REPLAY'
  | 'SECRET_MISMATCH'
  | 'PAIRING_MISMATCH'
  | 'REQUEST_MISMATCH'
  | 'UNAUTHORISED_TRANSITION'
  | 'SAS_NOT_CONFIRMED'
  | 'RECOVERY_CODE_CHECKSUM'
  | 'RECOVERY_CODE_MISMATCH'
  | 'RECOVERY_UNAVAILABLE';

export class PairingError extends Error {
  readonly code: PairingErrorCode;
  constructor(code: PairingErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'PairingError';
    this.code = code;
  }
}

export function fail(code: PairingErrorCode, message: string): never {
  throw new PairingError(code, message);
}
