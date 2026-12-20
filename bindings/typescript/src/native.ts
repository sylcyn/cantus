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

  streamCreatePair(opusId16: Uint8Array, octaveId16: Uint8Array, groupId16: Uint8Array): [bigint, bigint];
  streamSeal(streamHandle: bigint, plaintext: Uint8Array, padding: PaddingProfileCode): Uint8Array;
  streamOpen(streamHandle: bigint, envelope: Uint8Array): Uint8Array;

  clefNewMemory(fastTestKdf: boolean): bigint;
  clefRegisterUser(
    clefHandle: bigint,
    opusId16: Uint8Array,
    octaveId16: Uint8Array,
    username: string,
    password: string,
    nowMs: bigint,
  ): { userId: Uint8Array; masterHandle: bigint; recoveryKit: string };
  clefLoginPassword(
    clefHandle: bigint,
    opusId16: Uint8Array,
    username: string,
    password: string,
    nowMs: bigint,
    totpCode?: number,
  ): { tokenBytes: Uint8Array; masterHandle: bigint };
  clefVerifyToken(clefHandle: bigint, tokenBytes: Uint8Array, nowMs: bigint): Uint8Array;

  cadenceNewMemory(opusId16: Uint8Array, octaveId16: Uint8Array, deviceId16: Uint8Array, nowMs: bigint): bigint;
  cadenceRelayNew(): bigint;
  cadenceSetTextField(
    cadenceHandle: bigint,
    appKeyHandle: bigint,
    recordId16: Uint8Array,
    collection: string,
    field: string,
    value: string,
    nowMs: bigint,
  ): void;
  cadenceGetTextField(cadenceHandle: bigint, appKeyHandle: bigint, recordId16: Uint8Array, field: string): string;
  cadenceInsertCollabText(
    cadenceHandle: bigint,
    appKeyHandle: bigint,
    recordId16: Uint8Array,
    collection: string,
    field: string,
    visiblePos: number,
    text: string,
    nowMs: bigint,
  ): void;
  cadenceSoftDelete(
    cadenceHandle: bigint,
    appKeyHandle: bigint,
    recordId16: Uint8Array,
    collection: string,
    nowMs: bigint,
  ): void;
  cadenceRestore(
    cadenceHandle: bigint,
    appKeyHandle: bigint,
    recordId16: Uint8Array,
    collection: string,
    nowMs: bigint,
  ): void;
  cadenceShred(
    cadenceHandle: bigint,
    appKeyHandle: bigint,
    recordId16: Uint8Array,
    collection: string,
    nowMs: bigint,
  ): void;
  cadenceRecordStatus(cadenceHandle: bigint, appKeyHandle: bigint, recordId16: Uint8Array): number;
  cadenceSyncWithRelay(
    cadenceHandle: bigint,
    relayHandle: bigint,
    cursor: string,
    appKeyHandle: bigint,
    nowMs: bigint,
  ): { pushedOps: bigint; appliedRemoteOps: bigint };
}

/**
 * Safety net for handle owners that are garbage collected without `dispose()` having been
 * called: the registry frees the native handle so its key material does not stay in native
 * memory for the life of the process. `dispose()` remains the way to release a handle at a known
 * time; the JavaScript engine gives no guarantee about when, or whether, this callback runs.
 * The held value references only the bridge and the handle number, never the owner.
 */
const handleRegistry = new FinalizationRegistry<{ bridge: CantusNativeBridge; handle: bigint }>(
  ({ bridge, handle }) => {
    try {
      bridge.handleFree(handle);
    } catch {
      // Nothing can be reported from a finalization callback.
    }
  },
);

/** Registers `owner` so its native `handle` is freed if it is collected without `dispose()`. */
export function trackHandle(owner: object, bridge: CantusNativeBridge, handle: bigint): void {
  handleRegistry.register(owner, { bridge, handle }, owner);
}

/** Cancels the registration made by `trackHandle`; called by `dispose()` before it frees. */
export function untrackHandle(owner: object): void {
  handleRegistry.unregister(owner);
}

export const DEFAULT_ID: Uint8Array = new Uint8Array([
  0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1,
]);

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
