import {
  assertAbiCompatible,
  assertId16,
  CantusError,
  CantusStatus,
  trackHandle,
  untrackHandle,
  type CantusNativeBridge,
} from "./native.ts";

export class PolicyEngine {
  #bridge: CantusNativeBridge;
  #handle: bigint;

  constructor(bridge: CantusNativeBridge) {
    assertAbiCompatible(bridge);
    this.#bridge = bridge;
    this.#handle = bridge.keysigNew();
    trackHandle(this, bridge, this.#handle);
  }

  #raw(): bigint {
    if (this.#handle === 0n) {
      throw new CantusError(CantusStatus.InvalidHandle, "PolicyEngine handle already disposed");
    }
    return this.#handle;
  }

  assignUserRole(userId: Uint8Array, role: string): void {
    this.#bridge.keysigAssignUserRole(this.#raw(), assertId16(userId, "userId"), role);
  }

  revokeUserRole(userId: Uint8Array, role: string): void {
    this.#bridge.keysigRevokeUserRole(this.#raw(), assertId16(userId, "userId"), role);
  }

  addRolePolicy(
    policyId: string,
    allow: boolean,
    role: string,
    action: string,
    resourceType: string,
    requireSameOctave = true,
  ): void {
    this.#bridge.keysigAddRolePolicy(
      this.#raw(),
      policyId,
      allow,
      role,
      action,
      resourceType,
      requireSameOctave,
    );
  }

  evaluate(
    userId: Uint8Array,
    opusId: Uint8Array,
    principalOctave: Uint8Array,
    action: string,
    resourceType: string,
    resourceId: string,
    resourceOctave: Uint8Array,
  ): boolean {
    return this.#bridge.keysigEvaluate(
      this.#raw(),
      assertId16(userId, "userId"),
      assertId16(opusId, "opusId"),
      assertId16(principalOctave, "principalOctave"),
      action,
      resourceType,
      resourceId,
      assertId16(resourceOctave, "resourceOctave"),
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
