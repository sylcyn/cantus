package cantus;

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

        // Stream (0x02) Hybrid PQ continuous ratchet + replay rejection
        byte[] groupId = fill16((byte) 0x33);
        CantusNative.StreamPair pair = CantusNative.StreamSession.createPair(opus, octHome, groupId);
        try (CantusNative.StreamSession s0 = pair.leaf0();
             CantusNative.StreamSession s1 = pair.leaf1()) {
            byte[] m0 = s0.seal("java-0".getBytes(StandardCharsets.UTF_8), CantusNative.PADDING_BUCKET_256);
            byte[] m1 = s0.seal("java-1".getBytes(StandardCharsets.UTF_8), CantusNative.PADDING_BUCKET_256);
            check("java-1".equals(new String(s1.open(m1), StandardCharsets.UTF_8)), "out-of-order 1");
            check("java-0".equals(new String(s1.open(m0), StandardCharsets.UTF_8)), "out-of-order 0");
            boolean replayBlocked = false;
            try { s1.open(m1); } catch (CantusNative.CantusException ex) {
                replayBlocked = ex.status() == CantusNative.STATUS_DECRYPTION_FAILED;
            }
            check(replayBlocked, "replay must fail closed");
        }

        // Clef ZK identity + Cadence CRDT sync + Trash/Shred lifecycle
        long t0 = 1_766_000_000_000L;
        boolean fastKdfBlocked = false;
        try (CantusNative.ClefService _ = CantusNative.ClefService.createInMemory(true)) {}
        catch (CantusNative.CantusException ex) { fastKdfBlocked = ex.status() == CantusNative.STATUS_INVALID_ARGUMENT; }
        check(fastKdfBlocked, "production FFI build must reject fastTestKdf=true");

        // Handles: close() is idempotent, and a login with no TOTP code goes through the overload.
        CantusNative.MasterKey closedTwice = CantusNative.MasterKey.generate();
        closedTwice.close();
        closedTwice.close();
        boolean closedRejected = false;
        try (CantusNative.AppKey _ = closedTwice.deriveAppKey(opus, octHome, "todo")) {}
        catch (CantusNative.CantusException ex) { closedRejected = ex.status() == CantusNative.STATUS_INVALID_HANDLE; }
        check(closedRejected, "a closed handle must be rejected");
        try (CantusNative.ClefService totpClef = CantusNative.ClefService.createInMemory(false);
             CantusNative.RegisteredUser totpReg = totpClef.registerUser(
                 CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, "java_totp_alice", "Strong!Pass99#JavaTotp", t0);
             CantusNative.LoginSession totpLogin = totpClef.loginPassword(
                 CantusNative.DEFAULT_ID, "java_totp_alice", "Strong!Pass99#JavaTotp", t0 + 50, null)) {
            check(Arrays.equals(totpClef.verifyToken(totpLogin.tokenBytes(), t0 + 80), totpReg.userId()),
                "login without a TOTP code");
        }

        // Sealed SQLite Clef: the sidecar key file only opens with the passphrase that created it.
        java.nio.file.Path sealedDb = java.nio.file.Path.of(
            System.getProperty("java.io.tmpdir"), "cantus_java_sealed_" + System.nanoTime() + ".db");
        try {
            CantusNative.ClefService.openSqliteSealed(sealedDb.toString(), "correct horse battery", false).close();
            CantusNative.ClefService.openSqliteSealed(sealedDb.toString(), "correct horse battery", false).close();
            boolean wrongPassRejected = false;
            try (CantusNative.ClefService _ = CantusNative.ClefService.openSqliteSealed(
                     sealedDb.toString(), "wrong passphrase", false)) {}
            catch (CantusNative.CantusException ex) { wrongPassRejected = true; }
            check(wrongPassRejected, "sealed Clef key file must reject a wrong passphrase");
        } finally {
            for (String suffix : new String[] {"", ".keys", "-wal", "-shm"}) {
                try { java.nio.file.Files.deleteIfExists(java.nio.file.Path.of(sealedDb + suffix)); }
                catch (java.io.IOException ignored) { }
            }
        }

        try (CantusNative.ClefService clef = CantusNative.ClefService.createInMemory(false);
             CantusNative.RegisteredUser reg = clef.registerUser(
                 CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, "java_alice", "Strong!Pass99#Java", t0);
             CantusNative.LoginSession login = clef.loginPassword(
                 CantusNative.DEFAULT_ID, "java_alice", "Strong!Pass99#Java", t0 + 50);
             CantusNative.AppKey ak = login.masterKey().deriveAppKey(
                 CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, "notes");
             CantusNative.BlindRelay relay = CantusNative.BlindRelay.create();
             CantusNative.CadenceEngine c1 = CantusNative.CadenceEngine.createInMemory(
                 CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, fill16((byte) 0x01), t0);
             CantusNative.CadenceEngine c2 = CantusNative.CadenceEngine.createInMemory(
                 CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, fill16((byte) 0x02), t0)) {
            check(Arrays.equals(clef.verifyToken(login.tokenBytes(), t0 + 80), reg.userId()), "token verify");
            c1.setTextField(ak, rec, "notes", "title", "Java Note", t0 + 100);
            c1.insertCollabText(ak, rec, "notes", "body", 0, "Hi ", t0 + 110);
            c1.syncWith(relay, "c1", ak, t0 + 120);
            c2.syncWith(relay, "c2", ak, t0 + 130);
            c2.insertCollabText(ak, rec, "notes", "body", 3, "Java!", t0 + 140);
            c2.syncWith(relay, "c2", ak, t0 + 150);
            c1.syncWith(relay, "c1", ak, t0 + 160);
            check("Java Note".equals(c1.getTextField(ak, rec, "title")), "field sync");
            check("Hi Java!".equals(c1.getTextField(ak, rec, "body")), "collab sync");
            c1.softDelete(ak, rec, "notes", t0 + 170);
            check(c1.recordStatus(ak, rec) == 2, "trashed status");
            c1.restore(ak, rec, "notes", t0 + 180);
            check(c1.recordStatus(ak, rec) == 1, "active status");
            c1.shred(ak, rec, "notes", t0 + 190);
            check(c1.recordStatus(ak, rec) == 3, "shredded status");

            // Live encrypted TCP EchoServer + pinned EchoClient + OPAQUE auth + Cadence TCP sync
            byte[] tcpRec = fill16((byte) 0xbc);
            try (CantusNative.EchoServer srv = CantusNative.EchoServer.startInMemory("127.0.0.1:0");
                 CantusNative.EchoClient bcli = CantusNative.EchoClient.connect(srv.localAddr(), srv.nodeVerifyingKey());
                 CantusNative.EchoClient bcliB = CantusNative.EchoClient.connect(srv.localAddr(), srv.nodeVerifyingKey());
                 CantusNative.CadenceEngine ta = CantusNative.CadenceEngine.createInMemory(
                     CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, fill16((byte) 0x01), t0);
                 CantusNative.CadenceEngine tb = CantusNative.CadenceEngine.createInMemory(
                     CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, fill16((byte) 0x02), t0)) {
                check(fourPart.equals(bcli.serverVersion()), "broker version over TCP");
                ta.setTextField(ak, tcpRec, "notes", "title", "Java TCP Sync", t0 + 210);
                boolean unauthBlocked = false;
                try { ta.SyncWithEcho(bcli, "java-a", ak, t0 + 215); }
                catch (CantusNative.CantusException ex) { unauthBlocked = true; }
                check(unauthBlocked, "unauthenticated broker sync must fail closed");

                try (CantusNative.RegisteredUser bReg = bcli.registerUser(
                         CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, "java_tcp_alice", "Strong!Pass99#Broker", t0);
                     CantusNative.LoginSession bLogin = bcli.loginPassword(
                         CantusNative.DEFAULT_ID, "java_tcp_alice", "Strong!Pass99#Broker")) {
                    bcliB.authenticate(bLogin.tokenBytes());
                    long[] s1 = ta.SyncWithEcho(bcli, "java-a", ak, t0 + 220);
                    check(s1[0] == 1L, "expected 1 pushed op over TCP");
                    long[] s2 = tb.SyncWithEcho(bcliB, "java-b", ak, t0 + 230);
                    check(s2[1] == 1L, "expected 1 applied op over TCP");
                    check("Java TCP Sync".equals(tb.getTextField(ak, tcpRec, "title")), "tcp synced title");
                }

                // A second user joins the existing Octave only with a single-use invite.
                boolean uninvitedRejected = false;
                try { bcliB.registerUser(CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, "java_tcp_bob", "Strong!Pass99#Bob", t0 + 240).close(); }
                catch (CantusNative.CantusException ex) { uninvitedRejected = true; }
                check(uninvitedRejected, "joining an existing Octave without an invite must be rejected");
                byte[] invite = srv.issueRegistrationInvite(CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, 60_000L);
                bcliB.registerUser(CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, "java_tcp_bob", "Strong!Pass99#Bob", invite, t0 + 240).close();
                boolean inviteReuseRejected = false;
                try { bcliB.registerUser(CantusNative.DEFAULT_ID, CantusNative.DEFAULT_ID, "java_tcp_carol", "Strong!Pass99#Bob", invite, t0 + 240).close(); }
                catch (CantusNative.CantusException ex) { inviteReuseRejected = true; }
                check(inviteReuseRejected, "a registration invite must be single-use");
            }

            // Mode 2 cross-process LocalIpcServer / LocalIpcClient per-app isolation + Revoke + Lock
            try (CantusNative.LocalIpcServer ipcSrv = CantusNative.LocalIpcServer.startUnlocked(
                     login.masterKey(), opus, octHome, alice, t0, 60_000L)) {
                byte[] ctrlDesc = ipcSrv.takeControllerDescriptor();
                boolean secondTakeRejected = false;
                try { ipcSrv.takeControllerDescriptor(); }
                catch (IllegalStateException ex) { secondTakeRejected = true; }
                check(secondTakeRejected, "controller descriptor must be exposed once");

                try (CantusNative.LocalIpcClient ipcCtrl = CantusNative.LocalIpcClient.connect(ctrlDesc);
                     CantusNative.LocalIpcClient ipcTodoCli = CantusNative.LocalIpcClient.connect(ipcSrv.issueAppDescriptor("todo"));
                     CantusNative.LocalIpcClient ipcContactsCli = CantusNative.LocalIpcClient.connect(ipcSrv.issueAppDescriptor("contacts"))) {
                    Arrays.fill(ctrlDesc, (byte) 0);
                    boolean ctrlDenied = false;
                    try (CantusNative.AppSessionGrant _ = ipcCtrl.requestAppKey("todo", t0 + 50)) {}
                    catch (CantusNative.CantusException ex) { ctrlDenied = ex.status() == CantusNative.STATUS_DECRYPTION_FAILED; }
                    check(ctrlDenied, "controller descriptor must not mint app keys by default");

                    boolean crossDenied = false;
                    try (CantusNative.AppSessionGrant _ = ipcTodoCli.requestAppKey("contacts", t0 + 50)) {}
                    catch (CantusNative.CantusException ex) { crossDenied = ex.status() == CantusNative.STATUS_DECRYPTION_FAILED; }
                    check(crossDenied, "app-scoped IPC client must not mint sibling app keys");

                    boolean appLockDenied = false;
                    try { ipcTodoCli.lock(); }
                    catch (CantusNative.CantusException ex) { appLockDenied = ex.status() == CantusNative.STATUS_DECRYPTION_FAILED; }
                    check(appLockDenied, "app-scoped IPC client must not lock vault daemon");

                    try (CantusNative.AppSessionGrant todoGrant = ipcTodoCli.requestAppKey("todo", t0 + 50);
                         CantusNative.AppSessionGrant contactsGrant = ipcContactsCli.requestAppKey("contacts", t0 + 50)) {
                        check(todoGrant.tokenBytes().length > 0 && contactsGrant.tokenBytes().length > 0, "ipc tokens");
                        byte[] ipcEnv = todoGrant.appKey().seal(opus, octHome, rec, 1L, pt, CantusNative.PADDING_BUCKET_256);
                        check(Arrays.equals(todoGrant.appKey().open(opus, octHome, rec, 1L, ipcEnv), pt), "ipc open");
                        boolean isolated = false;
                        try { contactsGrant.appKey().open(opus, octHome, rec, 1L, ipcEnv); }
                        catch (CantusNative.CantusException ex) { isolated = ex.status() == CantusNative.STATUS_NOT_FOUND; }
                        check(isolated, "ipc cross-app isolation");
                    }
                    check(ipcSrv.revokeAppToken("contacts"), "revokeAppToken(contacts) must return true");
                    boolean revokedBlocked = false;
                    try (CantusNative.AppSessionGrant _ = ipcContactsCli.requestAppKey("contacts", t0 + 70)) {}
                    catch (CantusNative.CantusException ex) { revokedBlocked = ex.status() == CantusNative.STATUS_DECRYPTION_FAILED; }
                    check(revokedBlocked, "revoked app token must reject subsequent grants");

                    ipcCtrl.lock();
                    boolean lockedOut = false;
                    try (CantusNative.AppSessionGrant _ = ipcTodoCli.requestAppKey("todo", t0 + 90)) {}
                    catch (CantusNative.CantusException ex) { lockedOut = ex.status() == CantusNative.STATUS_DECRYPTION_FAILED; }
                    check(lockedOut, "ipc lock must reject subsequent grants");
                }
            }
        }

        System.out.println("[Java " + Runtime.version().feature() + " FFM OK] Cantus " + CantusNative.versionInfoString() + " verified (Vault, Stream 0x02, Clef, Keysig, Cadence, TCP Echo, Mode 2 IPC).");
    }
}
