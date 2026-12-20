import {
  assertAbiCompatible,
  assertId16,
  CantusError,
  CantusStatus,
  PaddingProfile,
  trackHandle,
  untrackHandle,
  type CantusNativeBridge,
  type PaddingProfileCode,
} from "./native.ts";

export { PaddingProfile, type PaddingProfileCode };

export class AppKey {
  #bridge: CantusNativeBridge;
  #handle: bigint;

  constructor(bridge: CantusNativeBridge, handle: bigint) {
    this.#bridge = bridge;
    this.#handle = handle;
    trackHandle(this, bridge, this.#handle);
  }

  #raw(): bigint {
    if (this.#handle === 0n) {
      throw new CantusError(CantusStatus.InvalidHandle, "AppKey handle already disposed");
    }
    return this.#handle;
  }

  /** Internal numeric handle for cross-module native calls (Cadence/Clef). */
  rawHandle(): bigint {
    return this.#raw();
  }

  seal(
    opusId: Uint8Array,
    octaveId: Uint8Array,
    recordId: Uint8Array,
    version: bigint,
    plaintext: Uint8Array,
    padding: PaddingProfileCode = PaddingProfile.Bucket4K,
  ): Uint8Array {
    return this.#bridge.vaultSealForApp(
      this.#raw(),
      assertId16(opusId, "opusId"),
      assertId16(octaveId, "octaveId"),
      assertId16(recordId, "recordId"),
      version,
      plaintext,
      padding,
    );
  }

  open(
    opusId: Uint8Array,
    octaveId: Uint8Array,
    recordId: Uint8Array,
    version: bigint,
    envelope: Uint8Array,
  ): Uint8Array {
    return this.#bridge.vaultOpenForApp(
      this.#raw(),
      assertId16(opusId, "opusId"),
      assertId16(octaveId, "octaveId"),
      assertId16(recordId, "recordId"),
      version,
      envelope,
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

export class MasterKey {
  #bridge: CantusNativeBridge;
  #handle: bigint;

  private constructor(bridge: CantusNativeBridge, handle: bigint) {
    this.#bridge = bridge;
    this.#handle = handle;
    trackHandle(this, bridge, this.#handle);
  }

  static generate(bridge: CantusNativeBridge): MasterKey {
    assertAbiCompatible(bridge);
    return new MasterKey(bridge, bridge.masterKeyGenerate());
  }

  static recover(
    bridge: CantusNativeBridge,
    printableKit: string,
    wrappedMasterKey: Uint8Array,
  ): MasterKey {
    assertAbiCompatible(bridge);
    return new MasterKey(bridge, bridge.recoveryKitUnwrap(printableKit, wrappedMasterKey));
  }

  static fromHandle(bridge: CantusNativeBridge, handle: bigint): MasterKey {
    return new MasterKey(bridge, handle);
  }

  #raw(): bigint {
    if (this.#handle === 0n) {
      throw new CantusError(CantusStatus.InvalidHandle, "MasterKey handle already disposed");
    }
    return this.#handle;
  }

  deriveAppKey(opusId: Uint8Array, octaveId: Uint8Array, appId: string): AppKey {
    const h = this.#bridge.masterKeyDeriveAppKey(
      this.#raw(),
      assertId16(opusId, "opusId"),
      assertId16(octaveId, "octaveId"),
      appId,
    );
    return new AppKey(this.#bridge, h);
  }

  createRecoveryKit(): { printableKit: string; wrappedMasterKey: Uint8Array } {
    return this.#bridge.recoveryKitCreateAndWrap(this.#raw());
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

export class StreamSession {
  #bridge: CantusNativeBridge;
  #handle: bigint;

  private constructor(bridge: CantusNativeBridge, handle: bigint) {
    this.#bridge = bridge;
    this.#handle = handle;
    trackHandle(this, bridge, this.#handle);
  }

  static createPair(
    bridge: CantusNativeBridge,
    opusId: Uint8Array,
    octaveId: Uint8Array,
    groupId: Uint8Array,
  ): [StreamSession, StreamSession] {
    assertAbiCompatible(bridge);
    const [h0, h1] = bridge.streamCreatePair(
      assertId16(opusId, "opusId"),
      assertId16(octaveId, "octaveId"),
      assertId16(groupId, "groupId"),
    );
    return [new StreamSession(bridge, h0), new StreamSession(bridge, h1)];
  }

  #raw(): bigint {
    if (this.#handle === 0n) {
      throw new CantusError(CantusStatus.InvalidHandle, "StreamSession handle already disposed");
    }
    return this.#handle;
  }

  seal(plaintext: Uint8Array, padding: PaddingProfileCode = PaddingProfile.Bucket256): Uint8Array {
    return this.#bridge.streamSeal(this.#raw(), plaintext, padding);
  }

  open(envelope: Uint8Array): Uint8Array {
    return this.#bridge.streamOpen(this.#raw(), envelope);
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
