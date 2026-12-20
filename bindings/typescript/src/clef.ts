import { MasterKey } from "./fermata.ts";
import {
  CantusError,
  CantusStatus,
  DEFAULT_ID,
  assertAbiCompatible,
  assertId16,
  trackHandle,
  untrackHandle,
  type CantusNativeBridge,
} from "./native.ts";

export { DEFAULT_ID };

/** Clef deployment mode constants shared across TypeScript applications. */
export const ClefMode = {
  Embedded: "embedded",
  LocalBroker: "local_broker",
  NetworkNode: "network_node",
} as const;

export type ClefModeValue = (typeof ClefMode)[keyof typeof ClefMode];

/** Zero-knowledge Clef identity service backed by the unified Rust/WASM engine. */
export class ClefService {
  #bridge: CantusNativeBridge;
  #handle: bigint;

  private constructor(bridge: CantusNativeBridge, handle: bigint) {
    this.#bridge = bridge;
    this.#handle = handle;
    trackHandle(this, bridge, this.#handle);
  }

  static createInMemory(bridge: CantusNativeBridge, fastTestKdf = false): ClefService {
    assertAbiCompatible(bridge);
    return new ClefService(bridge, bridge.clefNewMemory(fastTestKdf));
  }

  #raw(): bigint {
    if (this.#handle === 0n) {
      throw new CantusError(CantusStatus.InvalidHandle, "ClefService handle already disposed");
    }
    return this.#handle;
  }

  registerUser(
    opusId: Uint8Array,
    octaveId: Uint8Array,
    username: string,
    password: string,
    nowMs: bigint,
  ): { userId: Uint8Array; masterKey: MasterKey; recoveryKit: string } {
    const res = this.#bridge.clefRegisterUser(
      this.#raw(),
      assertId16(opusId, "opusId"),
      assertId16(octaveId, "octaveId"),
      username,
      password,
      nowMs,
    );
    return {
      userId: res.userId,
      masterKey: MasterKey.fromHandle(this.#bridge, res.masterHandle),
      recoveryKit: res.recoveryKit,
    };
  }

  loginPassword(
    opusId: Uint8Array,
    username: string,
    password: string,
    nowMs: bigint,
    totpCode?: number,
  ): { tokenBytes: Uint8Array; masterKey: MasterKey } {
    const res = this.#bridge.clefLoginPassword(
      this.#raw(),
      assertId16(opusId, "opusId"),
      username,
      password,
      nowMs,
      totpCode,
    );
    return {
      tokenBytes: res.tokenBytes,
      masterKey: MasterKey.fromHandle(this.#bridge, res.masterHandle),
    };
  }

  verifyToken(tokenBytes: Uint8Array, nowMs: bigint): Uint8Array {
    return this.#bridge.clefVerifyToken(this.#raw(), tokenBytes, nowMs);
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
