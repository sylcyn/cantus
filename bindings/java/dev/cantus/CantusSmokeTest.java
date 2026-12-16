package dev.cantus;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Live OpenJDK 25 FFM smoke test against cantus_ffi. */
public final class CantusSmokeTest {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("ASSERTION FAILED: " + msg);
        }
    }

    private static byte[] fill16(byte b) {
        byte[] out = new byte[16];
        Arrays.fill(out, b);
        return out;
    }

    public static void main(String[] args) {
        check(CantusNative.abiVersion() == 1, "ABI version must be 1");
        String fourPart = CantusNative.fourPartVersion();
        check(fourPart.split("\\.").length == 4, "Expected 4-part version, got " + fourPart);

        byte[] opus = fill16((byte) 0x01);
        byte[] octHome = fill16((byte) 0x10);
        byte[] octWork = fill16((byte) 0x20);
        byte[] rec = fill16((byte) 0xaa);
        byte[] alice = fill16((byte) 0x55);
        byte[] pt = "java25 ffm zero-knowledge vault".getBytes(StandardCharsets.UTF_8);

        try (CantusNative.MasterKey umk = CantusNative.MasterKey.generate();
             CantusNative.AppKey todoKey = umk.deriveAppKey(opus, octHome, "todo");
             CantusNative.AppKey contactsKey = umk.deriveAppKey(opus, octHome, "contacts")) {

            byte[] env = todoKey.seal(opus, octHome, rec, 1L, pt, CantusNative.PADDING_BUCKET_4K);
            byte[] opened = todoKey.open(opus, octHome, rec, 1L, env);
            check(Arrays.equals(opened, pt), "decrypted plaintext mismatch");

            boolean crossAppRejected = false;
            try {
                contactsKey.open(opus, octHome, rec, 1L, env);
            } catch (CantusNative.CantusException ex) {
                crossAppRejected = ex.status() == CantusNative.STATUS_NOT_FOUND;
            }
            check(crossAppRejected, "cross-app decryption must fail with STATUS_NOT_FOUND");

            boolean rollbackRejected = false;
            try {
                todoKey.open(opus, octHome, rec, 2L, env);
            } catch (CantusNative.CantusException ex) {
                rollbackRejected = ex.status() == CantusNative.STATUS_DECRYPTION_FAILED;
            }
            check(rollbackRejected, "version rollback must fail with STATUS_DECRYPTION_FAILED");

            CantusNative.RecoveryBundle kit = umk.createRecoveryKit();
            try (CantusNative.MasterKey restored = CantusNative.MasterKey.recover(kit.printableKit(), kit.wrappedMasterKey());
                 CantusNative.AppKey restoredTodo = restored.deriveAppKey(opus, octHome, "todo")) {
                check(Arrays.equals(restoredTodo.open(opus, octHome, rec, 1L, env), pt), "recovered key mismatch");
            }
        }

        try (CantusNative.PolicyEngine eng = CantusNative.PolicyEngine.create()) {
            eng.assignUserRole(alice, "editor");
            eng.addRolePolicy("allow-docs", true, "editor", "docs:*", "document", true);
            check(eng.evaluate(alice, opus, octHome, "docs:write", "document", "d1", octHome), "same-octave allow");
            check(!eng.evaluate(alice, opus, octHome, "docs:write", "document", "d1", octWork), "cross-octave deny");

            eng.addRolePolicy("deny-delete", false, "editor", "docs:delete", "document", false);
            check(!eng.evaluate(alice, opus, octHome, "docs:delete", "document", "d1", octHome), "explicit deny wins");

            eng.revokeUserRole(alice, "editor");
            check(!eng.evaluate(alice, opus, octHome, "docs:write", "document", "d1", octHome), "revoked role denies");
        }

        System.out.println("[Java " + Runtime.version().feature() + " FFM OK] Cantus " + CantusNative.versionInfoString() + " verified.");
    }
}
