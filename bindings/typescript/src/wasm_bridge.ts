import {
  CantusError,
  CantusStatus,
  assertAbiCompatible,
  type CantusNativeBridge,
  type CantusStatusCode,
  type PaddingProfileCode,
} from "./native.ts";

interface WasmExports {
  memory: WebAssembly.Memory;
  cantus_wasm_alloc(size: number): number;
  cantus_wasm_dealloc(ptr: number, size: number): void;
  cantus_abi_version(): number;
  cantus_version_four_part(outBuf: number): number;
  cantus_version_info_string(outBuf: number): number;
  cantus_last_error(outBuf: number): number;
  cantus_buffer_free(buf: number): void;
  cantus_handle_free(handle: bigint): number;
  cantus_master_key_generate(outHandle: number): number;
  cantus_master_key_derive_app_key(
    masterHandle: bigint,
    opusPtr: number,
    octavePtr: number,
    appPtr: number,
    appLen: number,
    outHandle: number,
  ): number;
  cantus_vault_seal_for_app(
    appHandle: bigint,
    opusPtr: number,
    octavePtr: number,
    recPtr: number,
    version: bigint,
    ptPtr: number,
    ptLen: number,
    padding: number,
    outEnv: number,
  ): number;
  cantus_vault_open_for_app(
    appHandle: bigint,
    opusPtr: number,
    octavePtr: number,
    recPtr: number,
    version: bigint,
    envPtr: number,
    envLen: number,
    outPt: number,
  ): number;
  cantus_recovery_kit_create_and_wrap(masterHandle: bigint, outKit: number, outWrap: number): number;
  cantus_recovery_kit_unwrap(kitPtr: number, kitLen: number, wrapPtr: number, wrapLen: number, outHandle: number): number;
  cantus_keysig_new(outHandle: number): number;
  cantus_keysig_assign_user_role(eng: bigint, uidPtr: number, rolePtr: number, roleLen: number): number;
  cantus_keysig_revoke_user_role(eng: bigint, uidPtr: number, rolePtr: number, roleLen: number): number;
  cantus_keysig_add_role_policy(
    eng: bigint,
    pidPtr: number,
    pidLen: number,
    allow: number,
    rolePtr: number,
    roleLen: number,
    actPtr: number,
    actLen: number,
    rtPtr: number,
    rtLen: number,
    sameOct: number,
  ): number;
  cantus_keysig_evaluate(
    eng: bigint,
    uidPtr: number,
    opusPtr: number,
    pOctPtr: number,
    actPtr: number,
    actLen: number,
    rtPtr: number,
    rtLen: number,
    ridPtr: number,
    ridLen: number,
    rOctPtr: number,
    outAllowed: number,
  ): number;
  cantus_stream_create_pair(opusPtr: number, octPtr: number, grpPtr: number, outH0: number, outH1: number): number;
  cantus_stream_seal(stream: bigint, ptPtr: number, ptLen: number, padding: number, outEnv: number): number;
  cantus_stream_open(stream: bigint, envPtr: number, envLen: number, outPt: number): number;
  cantus_clef_new_memory(fastKdf: number, outHandle: number): number;
  cantus_clef_register_user(
    clef: bigint,
    opusPtr: number,
    octPtr: number,
    uPtr: number,
    uLen: number,
    pPtr: number,
    pLen: number,
    nowMs: bigint,
    outUidPtr: number,
    outMkPtr: number,
    outKitBuf: number,
  ): number;
  cantus_clef_login_password(
    clef: bigint,
    opusPtr: number,
    uPtr: number,
    uLen: number,
    pPtr: number,
    pLen: number,
    totp: bigint,
    nowMs: bigint,
    outTokBuf: number,
    outMkPtr: number,
  ): number;
  cantus_clef_verify_token(clef: bigint, tokPtr: number, tokLen: number, nowMs: bigint, outUidPtr: number): number;
  cantus_cadence_new_memory(opusPtr: number, octPtr: number, devPtr: number, nowMs: bigint, outHandle: number): number;
  cantus_cadence_relay_new(outHandle: number): number;
  cantus_cadence_set_text_field(
    cad: bigint,
    ak: bigint,
    recPtr: number,
    colPtr: number,
    colLen: number,
    fldPtr: number,
    fldLen: number,
    valPtr: number,
    valLen: number,
    nowMs: bigint,
  ): number;
  cantus_cadence_get_text_field(
    cad: bigint,
    ak: bigint,
    recPtr: number,
    fldPtr: number,
    fldLen: number,
    outValBuf: number,
  ): number;
  cantus_cadence_insert_collab_text(
    cad: bigint,
    ak: bigint,
    recPtr: number,
    colPtr: number,
    colLen: number,
    fldPtr: number,
    fldLen: number,
    pos: number,
    txtPtr: number,
    txtLen: number,
    nowMs: bigint,
  ): number;
  cantus_cadence_soft_delete(cad: bigint, ak: bigint, recPtr: number, colPtr: number, colLen: number, nowMs: bigint): number;
  cantus_cadence_restore(cad: bigint, ak: bigint, recPtr: number, colPtr: number, colLen: number, nowMs: bigint): number;
  cantus_cadence_shred(cad: bigint, ak: bigint, recPtr: number, colPtr: number, colLen: number, nowMs: bigint): number;
  cantus_cadence_record_status(cad: bigint, ak: bigint, recPtr: number, outStatus: number): number;
  cantus_cadence_sync_with_relay(
    cad: bigint,
    relay: bigint,
    curPtr: number,
    curLen: number,
    ak: bigint,
    nowMs: bigint,
    outPushed: number,
    outApplied: number,
  ): number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const CANTUS_BUF_SIZE = 12; // wasm32: 3 * u32 (ptr, len, cap)

/**
 * Instantiates the compiled Rust `cantus_ffi.wasm` binary with zero npm dependencies,
 * supplying CSPRNG bytes via `globalThis.crypto.getRandomValues`.
 */
export async function loadWasmBridge(wasmBytes: BufferSource): Promise<CantusNativeBridge> {
  let memoryRef: WebAssembly.Memory | null = null;
  const imports = {
    env: {
      cantus_host_random(destPtr: number, len: number): number {
        if (!memoryRef) return 1;
        try {
          // crypto.getRandomValues caps at 65536 bytes per call; chunk safely.
          let offset = 0;
          while (offset < len) {
            const chunk = Math.min(65536, len - offset);
            const slice = new Uint8Array(memoryRef.buffer, destPtr + offset, chunk);
            globalThis.crypto.getRandomValues(slice);
            offset += chunk;
          }
          return 0;
        } catch {
          return 1;
        }
      },
    },
  };

  const { instance } = await WebAssembly.instantiate(wasmBytes, imports);
  const ex = instance.exports as unknown as WasmExports;
  memoryRef = ex.memory;
  const bridge = new WasmCantusBridge(ex);
  assertAbiCompatible(bridge);
  return bridge;
}

class ScratchScope {
  #ex: WasmExports;
  #allocs: Array<[number, number]> = [];

  constructor(ex: WasmExports) {
    this.#ex = ex;
  }

  alloc(size: number): number {
    const actual = Math.max(size, 1);
    const ptr = this.#ex.cantus_wasm_alloc(actual);
    if (ptr === 0) {
      throw new CantusError(CantusStatus.InternalPanic, "WASM allocation failed");
    }
    this.#allocs.push([ptr, actual]);
    return ptr;
  }

  writeBytes(data: Uint8Array): [number, number] {
    if (data.byteLength === 0) {
      return [0, 0];
    }
    const ptr = this.alloc(data.byteLength);
    new Uint8Array(this.#ex.memory.buffer, ptr, data.byteLength).set(data);
    return [ptr, data.byteLength];
  }

  writeStr(text: string): [number, number] {
    const encoded = encoder.encode(text);
    try {
      return this.writeBytes(encoded);
    } finally {
      encoded.fill(0);
    }
  }

  readU64(ptr: number): bigint {
    return new DataView(this.#ex.memory.buffer).getBigUint64(ptr, true);
  }

  readU8(ptr: number): number {
    return new DataView(this.#ex.memory.buffer).getUint8(ptr);
  }

  readBytesCopy(ptr: number, len: number): Uint8Array {
    return new Uint8Array(this.#ex.memory.buffer, ptr, len).slice();
  }

  takeCantusBuffer(bufStructPtr: number): Uint8Array {
    try {
      const view = new DataView(this.#ex.memory.buffer);
      const dataPtr = view.getUint32(bufStructPtr, true);
      const dataLen = view.getUint32(bufStructPtr + 4, true);
      if (dataPtr === 0 || dataLen === 0) {
        return new Uint8Array(0);
      }
      return new Uint8Array(this.#ex.memory.buffer, dataPtr, dataLen).slice();
    } finally {
      this.#ex.cantus_buffer_free(bufStructPtr);
    }
  }

  releaseAll(): void {
    for (let i = this.#allocs.length - 1; i >= 0; i--) {
      const pair = this.#allocs[i];
      if (pair) {
        new Uint8Array(this.#ex.memory.buffer, pair[0], pair[1]).fill(0);
        this.#ex.cantus_wasm_dealloc(pair[0], pair[1]);
      }
    }
    this.#allocs.length = 0;
  }
}

class WasmCantusBridge implements CantusNativeBridge {
  #ex: WasmExports;

  constructor(ex: WasmExports) {
    this.#ex = ex;
  }

  #withScratch<T>(fn: (s: ScratchScope) => T): T {
    const scope = new ScratchScope(this.#ex);
    try {
      return fn(scope);
    } finally {
      scope.releaseAll();
    }
  }

  #check(status: number): void {
    if (status === CantusStatus.Ok) return;
    const detail = this.#withScratch((s) => {
      const errBuf = s.alloc(CANTUS_BUF_SIZE);
      if (this.#ex.cantus_last_error(errBuf) === CantusStatus.Ok) {
        return decoder.decode(s.takeCantusBuffer(errBuf));
      }
      return "";
    });
    throw new CantusError(status as CantusStatusCode, detail);
  }

  abiVersion(): number {
    return this.#ex.cantus_abi_version() >>> 0;
  }

  fourPartVersion(): string {
    return this.#withScratch((s) => {
      const buf = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_version_four_part(buf));
      return decoder.decode(s.takeCantusBuffer(buf));
    });
  }

  versionInfoString(): string {
    return this.#withScratch((s) => {
      const buf = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_version_info_string(buf));
      return decoder.decode(s.takeCantusBuffer(buf));
    });
  }

  handleFree(handle: bigint): void {
    this.#ex.cantus_handle_free(handle);
  }

  masterKeyGenerate(): bigint {
    return this.#withScratch((s) => {
      const out = s.alloc(8);
      this.#check(this.#ex.cantus_master_key_generate(out));
      return s.readU64(out);
    });
  }

  masterKeyDeriveAppKey(masterHandle: bigint, opusId16: Uint8Array, octaveId16: Uint8Array, appId: string): bigint {
    return this.#withScratch((s) => {
      const [op] = s.writeBytes(opusId16);
      const [oc] = s.writeBytes(octaveId16);
      const [ap, al] = s.writeStr(appId);
      const out = s.alloc(8);
      this.#check(this.#ex.cantus_master_key_derive_app_key(masterHandle, op, oc, ap, al, out));
      return s.readU64(out);
    });
  }

  vaultSealForApp(
    appHandle: bigint,
    opusId16: Uint8Array,
    octaveId16: Uint8Array,
    recordId16: Uint8Array,
    version: bigint,
    plaintext: Uint8Array,
    padding: PaddingProfileCode,
  ): Uint8Array {
    return this.#withScratch((s) => {
      const [op] = s.writeBytes(opusId16);
      const [oc] = s.writeBytes(octaveId16);
      const [rc] = s.writeBytes(recordId16);
      const [pt, pl] = s.writeBytes(plaintext);
      const out = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_vault_seal_for_app(appHandle, op, oc, rc, version, pt, pl, padding, out));
      return s.takeCantusBuffer(out);
    });
  }

  vaultOpenForApp(
    appHandle: bigint,
    opusId16: Uint8Array,
    octaveId16: Uint8Array,
    recordId16: Uint8Array,
    version: bigint,
    envelope: Uint8Array,
  ): Uint8Array {
    return this.#withScratch((s) => {
      const [op] = s.writeBytes(opusId16);
      const [oc] = s.writeBytes(octaveId16);
      const [rc] = s.writeBytes(recordId16);
      const [ev, el] = s.writeBytes(envelope);
      const out = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_vault_open_for_app(appHandle, op, oc, rc, version, ev, el, out));
      return s.takeCantusBuffer(out);
    });
  }

  recoveryKitCreateAndWrap(masterHandle: bigint): { printableKit: string; wrappedMasterKey: Uint8Array } {
    return this.#withScratch((s) => {
      const kitBuf = s.alloc(CANTUS_BUF_SIZE);
      const wrapBuf = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_recovery_kit_create_and_wrap(masterHandle, kitBuf, wrapBuf));
      return {
        printableKit: decoder.decode(s.takeCantusBuffer(kitBuf)),
        wrappedMasterKey: s.takeCantusBuffer(wrapBuf),
      };
    });
  }

  recoveryKitUnwrap(printableKit: string, wrappedMasterKey: Uint8Array): bigint {
    return this.#withScratch((s) => {
      const [kp, kl] = s.writeStr(printableKit);
      const [wp, wl] = s.writeBytes(wrappedMasterKey);
      const out = s.alloc(8);
      this.#check(this.#ex.cantus_recovery_kit_unwrap(kp, kl, wp, wl, out));
      return s.readU64(out);
    });
  }

  keysigNew(): bigint {
    return this.#withScratch((s) => {
      const out = s.alloc(8);
      this.#check(this.#ex.cantus_keysig_new(out));
      return s.readU64(out);
    });
  }

  keysigAssignUserRole(engineHandle: bigint, userId16: Uint8Array, role: string): void {
    this.#withScratch((s) => {
      const [u] = s.writeBytes(userId16);
      const [rp, rl] = s.writeStr(role);
      this.#check(this.#ex.cantus_keysig_assign_user_role(engineHandle, u, rp, rl));
    });
  }

  keysigRevokeUserRole(engineHandle: bigint, userId16: Uint8Array, role: string): void {
    this.#withScratch((s) => {
      const [u] = s.writeBytes(userId16);
      const [rp, rl] = s.writeStr(role);
      this.#check(this.#ex.cantus_keysig_revoke_user_role(engineHandle, u, rp, rl));
    });
  }

  keysigAddRolePolicy(
    engineHandle: bigint,
    policyId: string,
    allow: boolean,
    role: string,
    action: string,
    resourceType: string,
    requireSameOctave: boolean,
  ): void {
    this.#withScratch((s) => {
      const [pp, pl] = s.writeStr(policyId);
      const [rp, rl] = s.writeStr(role);
      const [ap, al] = s.writeStr(action);
      const [tp, tl] = s.writeStr(resourceType);
      this.#check(
        this.#ex.cantus_keysig_add_role_policy(
          engineHandle, pp, pl, allow ? 1 : 0, rp, rl, ap, al, tp, tl, requireSameOctave ? 1 : 0,
        ),
      );
    });
  }

  keysigEvaluate(
    engineHandle: bigint,
    userId16: Uint8Array,
    opusId16: Uint8Array,
    principalOctave16: Uint8Array,
    action: string,
    resourceType: string,
    resourceId: string,
    resourceOctave16: Uint8Array,
  ): boolean {
    return this.#withScratch((s) => {
      const [u] = s.writeBytes(userId16);
      const [op] = s.writeBytes(opusId16);
      const [po] = s.writeBytes(principalOctave16);
      const [ap, al] = s.writeStr(action);
      const [tp, tl] = s.writeStr(resourceType);
      const [ip, il] = s.writeStr(resourceId);
      const [ro] = s.writeBytes(resourceOctave16);
      const out = s.alloc(1);
      this.#check(this.#ex.cantus_keysig_evaluate(engineHandle, u, op, po, ap, al, tp, tl, ip, il, ro, out));
      return s.readU8(out) !== 0;
    });
  }

  streamCreatePair(opusId16: Uint8Array, octaveId16: Uint8Array, groupId16: Uint8Array): [bigint, bigint] {
    return this.#withScratch((s) => {
      const [op] = s.writeBytes(opusId16);
      const [oc] = s.writeBytes(octaveId16);
      const [gp] = s.writeBytes(groupId16);
      const h0 = s.alloc(8);
      const h1 = s.alloc(8);
      this.#check(this.#ex.cantus_stream_create_pair(op, oc, gp, h0, h1));
      return [s.readU64(h0), s.readU64(h1)];
    });
  }

  streamSeal(streamHandle: bigint, plaintext: Uint8Array, padding: PaddingProfileCode): Uint8Array {
    return this.#withScratch((s) => {
      const [pt, pl] = s.writeBytes(plaintext);
      const out = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_stream_seal(streamHandle, pt, pl, padding, out));
      return s.takeCantusBuffer(out);
    });
  }

  streamOpen(streamHandle: bigint, envelope: Uint8Array): Uint8Array {
    return this.#withScratch((s) => {
      const [ev, el] = s.writeBytes(envelope);
      const out = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_stream_open(streamHandle, ev, el, out));
      return s.takeCantusBuffer(out);
    });
  }

  clefNewMemory(fastTestKdf: boolean): bigint {
    return this.#withScratch((s) => {
      const out = s.alloc(8);
      this.#check(this.#ex.cantus_clef_new_memory(fastTestKdf ? 1 : 0, out));
      return s.readU64(out);
    });
  }

  clefRegisterUser(
    clefHandle: bigint,
    opusId16: Uint8Array,
    octaveId16: Uint8Array,
    username: string,
    password: string,
    nowMs: bigint,
  ): { userId: Uint8Array; masterHandle: bigint; recoveryKit: string } {
    return this.#withScratch((s) => {
      const [op] = s.writeBytes(opusId16);
      const [oc] = s.writeBytes(octaveId16);
      const [up, ul] = s.writeStr(username);
      const [pp, pl] = s.writeStr(password);
      const uidOut = s.alloc(16);
      const mkOut = s.alloc(8);
      const kitBuf = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_clef_register_user(clefHandle, op, oc, up, ul, pp, pl, nowMs, uidOut, mkOut, kitBuf));
      return {
        userId: s.readBytesCopy(uidOut, 16),
        masterHandle: s.readU64(mkOut),
        recoveryKit: decoder.decode(s.takeCantusBuffer(kitBuf)),
      };
    });
  }

  clefLoginPassword(
    clefHandle: bigint,
    opusId16: Uint8Array,
    username: string,
    password: string,
    nowMs: bigint,
    totpCode?: number,
  ): { tokenBytes: Uint8Array; masterHandle: bigint } {
    return this.#withScratch((s) => {
      const [op] = s.writeBytes(opusId16);
      const [up, ul] = s.writeStr(username);
      const [pp, pl] = s.writeStr(password);
      const tokBuf = s.alloc(CANTUS_BUF_SIZE);
      const mkOut = s.alloc(8);
      const totpArg = totpCode === undefined ? -1n : BigInt(totpCode);
      this.#check(this.#ex.cantus_clef_login_password(clefHandle, op, up, ul, pp, pl, totpArg, nowMs, tokBuf, mkOut));
      return {
        tokenBytes: s.takeCantusBuffer(tokBuf),
        masterHandle: s.readU64(mkOut),
      };
    });
  }

  clefVerifyToken(clefHandle: bigint, tokenBytes: Uint8Array, nowMs: bigint): Uint8Array {
    return this.#withScratch((s) => {
      const [tp, tl] = s.writeBytes(tokenBytes);
      const uidOut = s.alloc(16);
      this.#check(this.#ex.cantus_clef_verify_token(clefHandle, tp, tl, nowMs, uidOut));
      return s.readBytesCopy(uidOut, 16);
    });
  }

  cadenceNewMemory(opusId16: Uint8Array, octaveId16: Uint8Array, deviceId16: Uint8Array, nowMs: bigint): bigint {
    return this.#withScratch((s) => {
      const [op] = s.writeBytes(opusId16);
      const [oc] = s.writeBytes(octaveId16);
      const [dv] = s.writeBytes(deviceId16);
      const out = s.alloc(8);
      this.#check(this.#ex.cantus_cadence_new_memory(op, oc, dv, nowMs, out));
      return s.readU64(out);
    });
  }

  cadenceRelayNew(): bigint {
    return this.#withScratch((s) => {
      const out = s.alloc(8);
      this.#check(this.#ex.cantus_cadence_relay_new(out));
      return s.readU64(out);
    });
  }

  cadenceSetTextField(
    cadenceHandle: bigint,
    appKeyHandle: bigint,
    recordId16: Uint8Array,
    collection: string,
    field: string,
    value: string,
    nowMs: bigint,
  ): void {
    this.#withScratch((s) => {
      const [rc] = s.writeBytes(recordId16);
      const [cp, cl] = s.writeStr(collection);
      const [fp, fl] = s.writeStr(field);
      const [vp, vl] = s.writeStr(value);
      this.#check(this.#ex.cantus_cadence_set_text_field(cadenceHandle, appKeyHandle, rc, cp, cl, fp, fl, vp, vl, nowMs));
    });
  }

  cadenceGetTextField(cadenceHandle: bigint, appKeyHandle: bigint, recordId16: Uint8Array, field: string): string {
    return this.#withScratch((s) => {
      const [rc] = s.writeBytes(recordId16);
      const [fp, fl] = s.writeStr(field);
      const out = s.alloc(CANTUS_BUF_SIZE);
      this.#check(this.#ex.cantus_cadence_get_text_field(cadenceHandle, appKeyHandle, rc, fp, fl, out));
      return decoder.decode(s.takeCantusBuffer(out));
    });
  }

  cadenceInsertCollabText(
    cadenceHandle: bigint,
    appKeyHandle: bigint,
    recordId16: Uint8Array,
    collection: string,
    field: string,
    visiblePos: number,
    text: string,
    nowMs: bigint,
  ): void {
    this.#withScratch((s) => {
      const [rc] = s.writeBytes(recordId16);
      const [cp, cl] = s.writeStr(collection);
      const [fp, fl] = s.writeStr(field);
      const [tp, tl] = s.writeStr(text);
      this.#check(
        this.#ex.cantus_cadence_insert_collab_text(cadenceHandle, appKeyHandle, rc, cp, cl, fp, fl, visiblePos, tp, tl, nowMs),
      );
    });
  }

  cadenceSoftDelete(cadenceHandle: bigint, appKeyHandle: bigint, recordId16: Uint8Array, collection: string, nowMs: bigint): void {
    this.#withScratch((s) => {
      const [rc] = s.writeBytes(recordId16);
      const [cp, cl] = s.writeStr(collection);
      this.#check(this.#ex.cantus_cadence_soft_delete(cadenceHandle, appKeyHandle, rc, cp, cl, nowMs));
    });
  }

  cadenceRestore(cadenceHandle: bigint, appKeyHandle: bigint, recordId16: Uint8Array, collection: string, nowMs: bigint): void {
    this.#withScratch((s) => {
      const [rc] = s.writeBytes(recordId16);
      const [cp, cl] = s.writeStr(collection);
      this.#check(this.#ex.cantus_cadence_restore(cadenceHandle, appKeyHandle, rc, cp, cl, nowMs));
    });
  }

  cadenceShred(cadenceHandle: bigint, appKeyHandle: bigint, recordId16: Uint8Array, collection: string, nowMs: bigint): void {
    this.#withScratch((s) => {
      const [rc] = s.writeBytes(recordId16);
      const [cp, cl] = s.writeStr(collection);
      this.#check(this.#ex.cantus_cadence_shred(cadenceHandle, appKeyHandle, rc, cp, cl, nowMs));
    });
  }

  cadenceRecordStatus(cadenceHandle: bigint, appKeyHandle: bigint, recordId16: Uint8Array): number {
    return this.#withScratch((s) => {
      const [rc] = s.writeBytes(recordId16);
      const out = s.alloc(1);
      this.#check(this.#ex.cantus_cadence_record_status(cadenceHandle, appKeyHandle, rc, out));
      return s.readU8(out);
    });
  }

  cadenceSyncWithRelay(
    cadenceHandle: bigint,
    relayHandle: bigint,
    cursor: string,
    appKeyHandle: bigint,
    nowMs: bigint,
  ): { pushedOps: bigint; appliedRemoteOps: bigint } {
    return this.#withScratch((s) => {
      const [cp, cl] = s.writeStr(cursor);
      const pushed = s.alloc(8);
      const applied = s.alloc(8);
      this.#check(this.#ex.cantus_cadence_sync_with_relay(cadenceHandle, relayHandle, cp, cl, appKeyHandle, nowMs, pushed, applied));
      return {
        pushedOps: s.readU64(pushed),
        appliedRemoteOps: s.readU64(applied),
      };
    });
  }
}
