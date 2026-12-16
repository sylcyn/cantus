export const EXPECTED_ABI_VERSION = 1 as const;

export const CantusStatus = {
  Ok: 0,
  InvalidArgument: 1,
  InvalidHandle: 2,
  CryptoError: 3,
  DecryptionFailed: 4,
  NotFound: 5,
  InternalPanic: 99,
} as const;

export type CantusStatusCode = (typeof CantusStatus)[keyof typeof CantusStatus];

export const PaddingProfile = {
  Exact: 0,
  Bucket256: 1,
  Bucket4K: 2,
} as const;

export type PaddingProfileCode = (typeof PaddingProfile)[keyof typeof PaddingProfile];

export class CantusError extends Error {
  readonly status: CantusStatusCode;

  constructor(status: CantusStatusCode, message: string) {
    super(`Cantus error (${status}): ${message}`);
    this.name = "CantusError";
    this.status = status;
  }
}

/**
 * Low-level bridge implemented by either the single compiled WASM module (`cantus_ffi.wasm`)
 * or a Node N-API addon wrapping `cantus_ffi`. Secrets remain behind opaque bigint handles.
 */
export interface CantusNativeBridge {
  abiVersion(): number;
  fourPartVersion(): string;
  versionInfoString(): string;
  handleFree(handle: bigint): void;

  masterKeyGenerate(): bigint;
  masterKeyDeriveAppKey(masterHandle: bigint, opusId16: Uint8Array, octaveId16: Uint8Array, appId: string): bigint;
  vaultSealForApp(
    appHandle: bigint,
    opusId16: Uint8Array,
    octaveId16: Uint8Array,
    recordId16: Uint8Array,
    version: bigint,
    plaintext: Uint8Array,
    padding: PaddingProfileCode,
  ): Uint8Array;
  vaultOpenForApp(
    appHandle: bigint,
    opusId16: Uint8Array,
    octaveId16: Uint8Array,
    recordId16: Uint8Array,
    version: bigint,
    envelope: Uint8Array,
  ): Uint8Array;
  recoveryKitCreateAndWrap(masterHandle: bigint): { printableKit: string; wrappedMasterKey: Uint8Array };
  recoveryKitUnwrap(printableKit: string, wrappedMasterKey: Uint8Array): bigint;

  keysigNew(): bigint;
  keysigAssignUserRole(engineHandle: bigint, userId16: Uint8Array, role: string): void;
  keysigRevokeUserRole(engineHandle: bigint, userId16: Uint8Array, role: string): void;
  keysigAddRolePolicy(
    engineHandle: bigint,
    policyId: string,
    allow: boolean,
    role: string,
    action: string,
    resourceType: string,
    requireSameOctave: boolean,
  ): void;
  keysigEvaluate(
    engineHandle: bigint,
    userId16: Uint8Array,
    opusId16: Uint8Array,
    principalOctave16: Uint8Array,
    action: string,
    resourceType: string,
    resourceId: string,
    resourceOctave16: Uint8Array,
  ): boolean;
}

export function assertAbiCompatible(bridge: CantusNativeBridge): void {
  const actual = bridge.abiVersion();
  if (actual !== EXPECTED_ABI_VERSION) {
    throw new CantusError(
      CantusStatus.InvalidArgument,
      `Native ABI mismatch: expected ${EXPECTED_ABI_VERSION}, got ${actual}`,
    );
  }
}

export function assertId16(id: Uint8Array, name: string): Uint8Array {
  if (id.byteLength !== 16) {
    throw new CantusError(CantusStatus.InvalidArgument, `${name} must be exactly 16 bytes`);
  }
  return id;
}
