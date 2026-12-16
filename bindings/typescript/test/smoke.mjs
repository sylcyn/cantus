import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CantusError,
  CantusStatus,
  EXPECTED_ABI_VERSION,
  assertAbiCompatible,
  fermata,
  keysig,
  clef,
  cadence,
} from "../src/index.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const headerPath = path.resolve(here, "../../../crates/cantus-ffi/include/cantus.h");
const header = fs.readFileSync(headerPath, "utf8");

// 1. Verify C-ABI header exposes every symbol required by @cantus/sdk
for (const symbol of [
  "cantus_abi_version",
  "cantus_version_four_part",
  "cantus_version_info_string",
  "cantus_last_error",
  "cantus_buffer_free",
  "cantus_handle_free",
  "cantus_master_key_generate",
  "cantus_master_key_derive_app_key",
  "cantus_vault_seal_for_app",
  "cantus_vault_open_for_app",
  "cantus_recovery_kit_create_and_wrap",
  "cantus_recovery_kit_unwrap",
  "cantus_keysig_new",
  "cantus_keysig_assign_user_role",
  "cantus_keysig_revoke_user_role",
  "cantus_keysig_add_role_policy",
  "cantus_keysig_evaluate",
]) {
  assert.ok(header.includes(symbol), `Missing C-ABI symbol in cantus.h: ${symbol}`);
}

// 2. Verify ABI mismatch rejection and subpath exports
assert.equal(EXPECTED_ABI_VERSION, 1);
assert.equal(clef.ClefMode.LocalBroker, "local_broker");
assert.equal(cadence.RecordFilter.Active, "active");
assert.equal(cadence.SyncChannel.EphemeralPresence, 0x02);

assert.throws(
  () =>
    assertAbiCompatible({
      abiVersion: () => 999,
    }),
  (err) => err instanceof CantusError && err.status === CantusStatus.InvalidArgument,
);

// 3. Verify typed Fermata & Keysig handle wrappers enforce 16-byte IDs and double-dispose safety
const freed = [];
const mockBridge = {
  abiVersion: () => 1,
  fourPartVersion: () => "0.1.0.6",
  versionInfoString: () => "0.1.0.6 (test)",
  handleFree: (h) => freed.push(h),
  masterKeyGenerate: () => 101n,
  masterKeyDeriveAppKey: () => 102n,
  vaultSealForApp: (_h, _o, _oc, _r, _v, pt) => pt,
  vaultOpenForApp: (_h, _o, _oc, _r, _v, env) => env,
  recoveryKitCreateAndWrap: () => ({ printableKit: "TEST", wrappedMasterKey: new Uint8Array([1]) }),
  recoveryKitUnwrap: () => 103n,
  keysigNew: () => 201n,
  keysigAssignUserRole: () => {},
  keysigRevokeUserRole: () => {},
  keysigAddRolePolicy: () => {},
  keysigEvaluate: () => true,
};

const mk = fermata.MasterKey.generate(mockBridge);
const id16 = new Uint8Array(16).fill(1);
const ak = mk.deriveAppKey(id16, id16, "todo");
assert.throws(
  () => ak.seal(new Uint8Array(8), id16, id16, 1n, new Uint8Array([1])),
  (err) => err instanceof CantusError && err.status === CantusStatus.InvalidArgument,
);
ak.dispose();
ak.dispose(); // idempotent dispose must not double-free
mk.dispose();

const eng = new keysig.PolicyEngine(mockBridge);
assert.equal(eng.evaluate(id16, id16, id16, "docs:read", "doc", "1", id16), true);
eng.dispose();
assert.deepEqual(freed, [102n, 101n, 201n]);

console.log(`[TypeScript / Node ${process.version} OK] @cantus/sdk subpath exports, ABI checks, and handle lifecycle verified.`);
