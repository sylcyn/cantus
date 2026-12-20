import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CantusError,
  CantusStatus,
  DEFAULT_ID,
  EXPECTED_ABI_VERSION,
  PaddingProfile,
  cadence,
  clef,
  fermata,
  keysig,
  loadWasmBridge,
} from "../src/index.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPath =
  process.env.CANTUS_WASM_PATH ??
  path.resolve(here, "../../../target/wasm32-unknown-unknown/release/cantus_ffi.wasm");

const wasmBytes = await readFile(wasmPath);
const bridge = await loadWasmBridge(wasmBytes);

assert.equal(bridge.abiVersion(), EXPECTED_ABI_VERSION);
assert.equal(bridge.fourPartVersion().split(".").length, 4);

const opus = new Uint8Array(16).fill(0x01);
const octHome = new Uint8Array(16).fill(0x10);
const octWork = new Uint8Array(16).fill(0x20);
const rec = new Uint8Array(16).fill(0xaa);
const alice = new Uint8Array(16).fill(0x55);

// 1. Live Fermata Vault + Per-App HKDF Isolation + AAD Rollback Defense + Recovery Kit
const mk = fermata.MasterKey.generate(bridge);
const todoKey = mk.deriveAppKey(opus, octHome, "todo");
const contactsKey = mk.deriveAppKey(opus, octHome, "contacts");

const pt = new TextEncoder().encode("Pay mortgage via WASM");
const env = todoKey.seal(opus, octHome, rec, 1n, pt, PaddingProfile.Bucket4K);
assert.deepEqual(todoKey.open(opus, octHome, rec, 1n, env), pt);

assert.throws(
  () => contactsKey.open(opus, octHome, rec, 1n, env),
  (err) => err instanceof CantusError && err.status === CantusStatus.NotFound,
);
assert.throws(
  () => todoKey.open(opus, octHome, rec, 2n, env),
  (err) => err instanceof CantusError && err.status === CantusStatus.DecryptionFailed,
);

const { printableKit, wrappedMasterKey } = mk.createRecoveryKit();
const recoveredMk = fermata.MasterKey.recover(bridge, printableKit, wrappedMasterKey);
const recoveredTodo = recoveredMk.deriveAppKey(opus, octHome, "todo");
assert.deepEqual(recoveredTodo.open(opus, octHome, rec, 1n, env), pt);

recoveredTodo.dispose();
recoveredMk.dispose();
contactsKey.dispose();
todoKey.dispose();
todoKey.dispose(); // idempotent dispose
mk.dispose();

// 2. Live Keysig Offline RBAC / ABAC / Explicit-Deny Policy Evaluation
const policy = new keysig.PolicyEngine(bridge);
policy.assignUserRole(alice, "editor");
policy.addRolePolicy("allow-docs", true, "editor", "docs:*", "document", true);
assert.equal(policy.evaluate(alice, opus, octHome, "docs:write", "document", "d1", octHome), true);
assert.equal(policy.evaluate(alice, opus, octHome, "docs:write", "document", "d1", octWork), false);
policy.addRolePolicy("deny-delete", false, "editor", "docs:delete", "document", false);
assert.equal(policy.evaluate(alice, opus, octHome, "docs:delete", "document", "d1", octHome), false);
policy.revokeUserRole(alice, "editor");
assert.equal(policy.evaluate(alice, opus, octHome, "docs:write", "document", "d1", octHome), false);
policy.dispose();

// 3. Live Fermata Stream (0x02) Hybrid PQ Continuous Ratchet + Replay Rejection
const [s0, s1] = fermata.StreamSession.createPair(bridge, opus, octHome, new Uint8Array(16).fill(0x33));
const m0 = s0.seal(new TextEncoder().encode("wasm-0"), PaddingProfile.Bucket256);
const m1 = s0.seal(new TextEncoder().encode("wasm-1"), PaddingProfile.Bucket256);
assert.equal(new TextDecoder().decode(s1.open(m1)), "wasm-1");
assert.equal(new TextDecoder().decode(s1.open(m0)), "wasm-0");
assert.throws(
  () => s1.open(m1),
  (err) => err instanceof CantusError && err.status === CantusStatus.DecryptionFailed,
);
s0.dispose();
s1.dispose();

// 4. Live Clef ZK Identity + Cadence Multi-Device CRDT Sync + Trash/Shred in WASM!
const t0 = 1_766_000_000_000n;
assert.throws(
  () => clef.ClefService.createInMemory(bridge, true),
  (err) => err instanceof CantusError && err.status === CantusStatus.InvalidArgument,
);
const clefSvc = clef.ClefService.createInMemory(bridge, false);
const reg = clefSvc.registerUser(DEFAULT_ID, DEFAULT_ID, "ts_alice", "Strong!Pass99#Wasm", t0);
const login = clefSvc.loginPassword(DEFAULT_ID, "ts_alice", "Strong!Pass99#Wasm", t0 + 50n);
assert.deepEqual(clefSvc.verifyToken(login.tokenBytes, t0 + 80n), reg.userId);

const ak = login.masterKey.deriveAppKey(DEFAULT_ID, DEFAULT_ID, "notes");
const relay = new cadence.BlindRelay(bridge);
const c1 = cadence.CadenceEngine.createInMemory(bridge, DEFAULT_ID, DEFAULT_ID, new Uint8Array(16).fill(1), t0);
const c2 = cadence.CadenceEngine.createInMemory(bridge, DEFAULT_ID, DEFAULT_ID, new Uint8Array(16).fill(2), t0);

c1.setTextField(ak, rec, "notes", "title", "WASM Sovereign Note", t0 + 100n);
c1.insertCollabText(ak, rec, "notes", "body", 0, "Hi ", t0 + 110n);
c1.syncWith(relay, "c1", ak, t0 + 120n);
c2.syncWith(relay, "c2", ak, t0 + 130n);
c2.insertCollabText(ak, rec, "notes", "body", 3, "WASM!", t0 + 140n);
c2.syncWith(relay, "c2", ak, t0 + 150n);
c1.syncWith(relay, "c1", ak, t0 + 160n);

assert.equal(c1.getTextField(ak, rec, "title"), "WASM Sovereign Note");
assert.equal(c1.getTextField(ak, rec, "body"), "Hi WASM!");

c1.softDelete(ak, rec, "notes", t0 + 170n);
assert.equal(c1.recordStatus(ak, rec), 2);
c1.restore(ak, rec, "notes", t0 + 180n);
assert.equal(c1.recordStatus(ak, rec), 1);
c1.shred(ak, rec, "notes", t0 + 190n);
assert.equal(c1.recordStatus(ak, rec), 3);

c1.dispose();
c2.dispose();
relay.dispose();
ak.dispose();
login.masterKey.dispose();
reg.masterKey.dispose();
clefSvc.dispose();

// dispose() is idempotent, and an owner collected without dispose() has its handle freed by the
// finalization safety net (only observable when Node runs with --expose-gc).
const disposedTwice = fermata.MasterKey.generate(bridge);
disposedTwice.dispose();
disposedTwice.dispose();
if (typeof globalThis.gc === "function") {
  const freed = [];
  const countingBridge = {
    abiVersion: () => bridge.abiVersion(),
    masterKeyGenerate: () => bridge.masterKeyGenerate(),
    handleFree: (h) => { freed.push(h); bridge.handleFree(h); },
  };
  (() => { fermata.MasterKey.generate(countingBridge); })();
  for (let i = 0; i < 200 && freed.length === 0; i++) {
    globalThis.gc();
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(freed.length, 1, "an undisposed MasterKey must be freed by the finalizer");
}

console.log(
  `[TypeScript / Node ${process.version} LIVE WASM OK] Cantus ${bridge.versionInfoString()} verified (Vault, Stream 0x02, Clef, Keysig, Cadence).`,
);
