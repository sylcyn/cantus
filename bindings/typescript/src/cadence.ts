import type { AppKey } from "./fermata.ts";
import {
  CantusError,
  CantusStatus,
  assertAbiCompatible,
  assertId16,
  trackHandle,
  untrackHandle,
  type CantusNativeBridge,
} from "./native.ts";

/** Global soft-delete filter values aligned with cantus-tonic::RecordFilter. */
export const RecordFilter = {
  Active: "active",
  Trashed: "trashed",
  All: "all",
} as const;

export type RecordFilterValue = (typeof RecordFilter)[keyof typeof RecordFilter];

/** Dual-channel sync framing identifiers aligned with cantus-cadence::SyncChannel. */
export const SyncChannel = {
  DurableOps: 0x01,
  EphemeralPresence: 0x02,
} as const;

/** Blind relay hub for multi-engine zero-knowledge CRDT sync. */
export class BlindRelay {
  #bridge: CantusNativeBridge;
  #handle: bigint;

  constructor(bridge: CantusNativeBridge) {
    assertAbiCompatible(bridge);
    this.#bridge = bridge;
    this.#handle = bridge.cadenceRelayNew();
    trackHandle(this, bridge, this.#handle);
  }

  rawHandle(): bigint {
    if (this.#handle === 0n) {
      throw new CantusError(CantusStatus.InvalidHandle, "BlindRelay handle already disposed");
    }
    return this.#handle;
  }

  dispose(): void {
    if (this.#handle !== 0n) {
      const h = this.#handle;
      this.#handle = 0n;
      untrackHandle(this);
      this.#bridge.handleFree(h);
    }
  }
}

/** Offline-first CRDT field & collaborative text engine backed by Rust/WASM. */
export class CadenceEngine {
  #bridge: CantusNativeBridge;
  #handle: bigint;

  private constructor(bridge: CantusNativeBridge, handle: bigint) {
    this.#bridge = bridge;
    this.#handle = handle;
    trackHandle(this, bridge, this.#handle);
  }

  static createInMemory(
    bridge: CantusNativeBridge,
    opusId: Uint8Array,
    octaveId: Uint8Array,
    deviceId: Uint8Array,
    nowMs: bigint,
  ): CadenceEngine {
    assertAbiCompatible(bridge);
    const h = bridge.cadenceNewMemory(
      assertId16(opusId, "opusId"),
      assertId16(octaveId, "octaveId"),
      assertId16(deviceId, "deviceId"),
      nowMs,
    );
    return new CadenceEngine(bridge, h);
  }

  #raw(): bigint {
    if (this.#handle === 0n) {
      throw new CantusError(CantusStatus.InvalidHandle, "CadenceEngine handle already disposed");
    }
    return this.#handle;
  }

  setTextField(
    appKey: AppKey,
    recordId: Uint8Array,
    collection: string,
    field: string,
    value: string,
    nowMs: bigint,
  ): void {
    this.#bridge.cadenceSetTextField(
      this.#raw(),
      appKey.rawHandle(),
      assertId16(recordId, "recordId"),
      collection,
      field,
      value,
      nowMs,
    );
  }

  getTextField(appKey: AppKey, recordId: Uint8Array, field: string): string {
    return this.#bridge.cadenceGetTextField(
      this.#raw(),
      appKey.rawHandle(),
      assertId16(recordId, "recordId"),
      field,
    );
  }

  insertCollabText(
    appKey: AppKey,
    recordId: Uint8Array,
    collection: string,
    field: string,
    visiblePos: number,
    text: string,
    nowMs: bigint,
  ): void {
    this.#bridge.cadenceInsertCollabText(
      this.#raw(),
      appKey.rawHandle(),
      assertId16(recordId, "recordId"),
      collection,
      field,
      visiblePos,
      text,
      nowMs,
    );
  }

  softDelete(appKey: AppKey, recordId: Uint8Array, collection: string, nowMs: bigint): void {
    this.#bridge.cadenceSoftDelete(
      this.#raw(),
      appKey.rawHandle(),
      assertId16(recordId, "recordId"),
      collection,
      nowMs,
    );
  }

  restore(appKey: AppKey, recordId: Uint8Array, collection: string, nowMs: bigint): void {
    this.#bridge.cadenceRestore(
      this.#raw(),
      appKey.rawHandle(),
      assertId16(recordId, "recordId"),
      collection,
      nowMs,
    );
  }

  shred(appKey: AppKey, recordId: Uint8Array, collection: string, nowMs: bigint): void {
    this.#bridge.cadenceShred(
      this.#raw(),
      appKey.rawHandle(),
      assertId16(recordId, "recordId"),
      collection,
      nowMs,
    );
  }

  recordStatus(appKey: AppKey, recordId: Uint8Array): number {
    return this.#bridge.cadenceRecordStatus(
      this.#raw(),
      appKey.rawHandle(),
      assertId16(recordId, "recordId"),
    );
  }

  syncWith(
    relay: BlindRelay,
    cursor: string,
    appKey: AppKey,
    nowMs: bigint,
  ): { pushedOps: bigint; appliedRemoteOps: bigint } {
    return this.#bridge.cadenceSyncWithRelay(
      this.#raw(),
      relay.rawHandle(),
      cursor,
      appKey.rawHandle(),
      nowMs,
    );
  }

  dispose(): void {
    if (this.#handle !== 0n) {
      const h = this.#handle;
      this.#handle = 0n;
      untrackHandle(this);
      this.#bridge.handleFree(h);
    }
  }
}
