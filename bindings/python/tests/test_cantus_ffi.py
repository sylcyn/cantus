"""Live FFI smoke test for Python Cantus bindings against cantus_ffi."""

import os
import tempfile
import unittest
from pathlib import Path

import cantus


class TestCantusFfi(unittest.TestCase):
    def test_end_to_end_vault_recovery_and_keysig(self) -> None:
        self.assertEqual(cantus.abi_version(), 1)
        self.assertEqual(len(cantus.four_part_version().split(".")), 4)

        opus = bytes([0x01] * 16)
        oct_home = bytes([0x10] * 16)
        oct_work = bytes([0x20] * 16)
        rec = bytes([0xAB] * 16)
        alice = bytes([0x55] * 16)

        with cantus.MasterKey.generate() as umk:
            with umk.derive_app_key(opus, oct_home, "todo") as todo_key, \
                 umk.derive_app_key(opus, oct_home, "contacts") as contacts_key:
                env = todo_key.seal(opus, oct_home, rec, 1, b"call dentist")
                self.assertEqual(todo_key.open(opus, oct_home, rec, 1, env), b"call dentist")

                with self.assertRaises(cantus.CantusError) as ctx:
                    contacts_key.open(opus, oct_home, rec, 1, env)
                self.assertEqual(ctx.exception.status, cantus.CantusStatus.NOT_FOUND)

                with self.assertRaises(cantus.CantusError) as ctx2:
                    todo_key.open(opus, oct_home, rec, 2, env)
                self.assertEqual(ctx2.exception.status, cantus.CantusStatus.DECRYPTION_FAILED)

            printable, wrapped = umk.create_recovery_kit()
            with cantus.MasterKey.recover(printable, wrapped) as restored, \
                 restored.derive_app_key(opus, oct_home, "todo") as restored_todo:
                self.assertEqual(restored_todo.open(opus, oct_home, rec, 1, env), b"call dentist")

        with cantus.PolicyEngine() as engine:
            engine.assign_user_role(alice, "editor")
            engine.add_role_policy("allow-notes", True, "editor", "notes:*", "note", True)
            self.assertTrue(engine.evaluate(alice, opus, oct_home, "notes:edit", "note", "n1", oct_home))
            self.assertFalse(engine.evaluate(alice, opus, oct_home, "notes:edit", "note", "n1", oct_work))

            engine.add_role_policy("deny-shred", False, "editor", "notes:shred", "note", False)
            self.assertFalse(engine.evaluate(alice, opus, oct_home, "notes:shred", "note", "n1", oct_home))

            engine.revoke_user_role(alice, "editor")
            self.assertFalse(engine.evaluate(alice, opus, oct_home, "notes:edit", "note", "n1", oct_home))

        # Stream (0x02) Hybrid PQ ratchet + out-of-order + replay defense
        group_id = bytes([0x33] * 16)
        s_alice, s_bob = cantus.StreamSession.create_pair(opus, oct_home, group_id)
        with s_alice, s_bob:
            m0 = s_alice.seal(b"py-msg-0")
            m1 = s_alice.seal(b"py-msg-1")
            self.assertEqual(s_bob.open(m1), b"py-msg-1")
            self.assertEqual(s_bob.open(m0), b"py-msg-0")
            with self.assertRaises(cantus.CantusError) as rctx:
                s_bob.open(m1)
            self.assertEqual(rctx.exception.status, cantus.CantusStatus.DECRYPTION_FAILED)

        # Clef ZK register/login/token + Cadence multi-device sync + Trash/Shred
        t0 = 1_766_000_000_000
        with self.assertRaises(cantus.CantusError) as fkctx:
            cantus.ClefService.create_in_memory(fast_test_kdf=True)
        self.assertEqual(fkctx.exception.status, cantus.CantusStatus.INVALID_ARGUMENT)
        with cantus.ClefService.create_in_memory(fast_test_kdf=False) as clef:
            uid, reg_mk, _kit = clef.register_user(
                cantus.DEFAULT_ID, cantus.DEFAULT_ID, "py_alice", "Strong!Pass99#Py", t0
            )
            with reg_mk:
                tok, login_mk = clef.login_password(
                    cantus.DEFAULT_ID, "py_alice", "Strong!Pass99#Py", t0 + 50
                )
                with login_mk:
                    self.assertEqual(clef.verify_token(tok, t0 + 100), uid)
                    with login_mk.derive_app_key(cantus.DEFAULT_ID, cantus.DEFAULT_ID, "notes") as ak, \
                         cantus.BlindRelay() as relay, \
                         cantus.CadenceEngine.create_in_memory(cantus.DEFAULT_ID, cantus.DEFAULT_ID, bytes([1]*16), t0) as c1, \
                         cantus.CadenceEngine.create_in_memory(cantus.DEFAULT_ID, cantus.DEFAULT_ID, bytes([2]*16), t0) as c2:
                        c1.set_text_field(ak, rec, "notes", "title", "Python Note", t0 + 110)
                        c1.insert_collab_text(ak, rec, "notes", "body", 0, "Hi ", t0 + 120)
                        c1.sync_with(relay, "c1", ak, t0 + 130)
                        c2.sync_with(relay, "c2", ak, t0 + 140)
                        c2.insert_collab_text(ak, rec, "notes", "body", 3, "Python!", t0 + 150)
                        c2.sync_with(relay, "c2", ak, t0 + 160)
                        c1.sync_with(relay, "c1", ak, t0 + 170)
                        self.assertEqual(c1.get_text_field(ak, rec, "title"), "Python Note")
                        self.assertEqual(c1.get_text_field(ak, rec, "body"), "Hi Python!")
                        c1.soft_delete(ak, rec, "notes", t0 + 180)
                        self.assertEqual(c1.record_status(ak, rec), 2)
                        c1.restore(ak, rec, "notes", t0 + 190)
                        self.assertEqual(c1.record_status(ak, rec), 1)
                        c1.shred(ak, rec, "notes", t0 + 200)
                        self.assertEqual(c1.record_status(ak, rec), 3)

                        # Live encrypted TCP EchoServer + pinned EchoClient + OPAQUE auth + Cadence TCP sync
                        tcp_rec = bytes([0xBC] * 16)
                        with cantus.EchoServer.start_in_memory("127.0.0.1:0") as srv, \
                             cantus.EchoClient.connect(srv.local_addr, srv.node_verifying_key) as bcli, \
                             cantus.EchoClient.connect(srv.local_addr, srv.node_verifying_key) as bcli_b, \
                             cantus.CadenceEngine.create_in_memory(cantus.DEFAULT_ID, cantus.DEFAULT_ID, bytes([1]*16), t0) as ta, \
                             cantus.CadenceEngine.create_in_memory(cantus.DEFAULT_ID, cantus.DEFAULT_ID, bytes([2]*16), t0) as tb:
                            self.assertEqual(bcli.server_version(), cantus.four_part_version())
                            ta.set_text_field(ak, tcp_rec, "notes", "title", "Python TCP Sync", t0 + 210)
                            with self.assertRaises(cantus.CantusError):
                                ta.sync_with_echo(bcli, "py-a", ak, t0 + 215)
                            _, b_reg_mk, _ = bcli.register_user(
                                cantus.DEFAULT_ID, cantus.DEFAULT_ID, "py_tcp_alice", "Strong!Pass99#Broker", t0
                            )
                            with b_reg_mk:
                                b_tok, b_login_mk = bcli.login_password(
                                    cantus.DEFAULT_ID, "py_tcp_alice", "Strong!Pass99#Broker"
                                )
                                with b_login_mk:
                                    bcli_b.authenticate(b_tok)
                                    pushed, _ = ta.sync_with_echo(bcli, "py-a", ak, t0 + 220)
                                    self.assertEqual(pushed, 1)
                                    _, applied = tb.sync_with_echo(bcli_b, "py-b", ak, t0 + 230)
                                    self.assertEqual(applied, 1)
                                    self.assertEqual(tb.get_text_field(ak, tcp_rec, "title"), "Python TCP Sync")

                            # A second user joins the existing Octave only with a single-use invite.
                            bob = ("py_tcp_bob", "Strong!Pass99#Bob", t0 + 240)
                            with self.assertRaises(cantus.CantusError):
                                bcli_b.register_user(cantus.DEFAULT_ID, cantus.DEFAULT_ID, *bob)
                            invite = srv.issue_registration_invite(cantus.DEFAULT_ID, cantus.DEFAULT_ID, 60_000)
                            _, bob_mk, _ = bcli_b.register_user(
                                cantus.DEFAULT_ID, cantus.DEFAULT_ID, *bob, invite=invite
                            )
                            bob_mk.close()
                            with self.assertRaises(cantus.CantusError):
                                bcli_b.register_user(
                                    cantus.DEFAULT_ID, cantus.DEFAULT_ID, "py_tcp_carol", bob[1], bob[2], invite=invite
                                )

                    # Mode 2 cross-process LocalIpcServer / LocalIpcClient per-app isolation + Revoke + Lock
                    with cantus.LocalIpcServer.start_unlocked(
                        login_mk, opus, oct_home, alice, t0, 60_000
                    ) as ipc_srv:
                        ctrl_desc = ipc_srv.take_controller_descriptor()
                        with self.assertRaises(RuntimeError):
                            ipc_srv.take_controller_descriptor()
                        with cantus.LocalIpcClient.connect(ctrl_desc) as ipc_ctrl, \
                             cantus.LocalIpcClient.connect(ipc_srv.issue_app_descriptor("todo")) as ipc_todo_cli, \
                             cantus.LocalIpcClient.connect(ipc_srv.issue_app_descriptor("contacts")) as ipc_contacts_cli:
                            with self.assertRaises(cantus.CantusError) as cctx:
                                ipc_ctrl.request_app_key("todo", t0 + 50)
                            self.assertEqual(cctx.exception.status, cantus.CantusStatus.DECRYPTION_FAILED)
                            with self.assertRaises(cantus.CantusError) as xctx:
                                ipc_todo_cli.request_app_key("contacts", t0 + 50)
                            self.assertEqual(xctx.exception.status, cantus.CantusStatus.DECRYPTION_FAILED)
                            with self.assertRaises(cantus.CantusError) as ldeny:
                                ipc_todo_cli.lock()
                            self.assertEqual(ldeny.exception.status, cantus.CantusStatus.DECRYPTION_FAILED)

                            ipc_todo, tok1 = ipc_todo_cli.request_app_key("todo", t0 + 50)
                            ipc_contacts, tok2 = ipc_contacts_cli.request_app_key("contacts", t0 + 50)
                            with ipc_todo, ipc_contacts:
                                self.assertGreater(len(tok1), 0)
                                self.assertGreater(len(tok2), 0)
                                env2 = ipc_todo.seal(opus, oct_home, rec, 1, b"py ipc secret")
                                self.assertEqual(ipc_todo.open(opus, oct_home, rec, 1, env2), b"py ipc secret")
                                with self.assertRaises(cantus.CantusError) as ictx:
                                    ipc_contacts.open(opus, oct_home, rec, 1, env2)
                                self.assertEqual(ictx.exception.status, cantus.CantusStatus.NOT_FOUND)
                            self.assertTrue(ipc_srv.revoke_app_token("contacts"))
                            with self.assertRaises(cantus.CantusError) as rvk_ctx:
                                ipc_contacts_cli.request_app_key("contacts", t0 + 70)
                            self.assertEqual(rvk_ctx.exception.status, cantus.CantusStatus.DECRYPTION_FAILED)
                            ipc_ctrl.lock()
                            with self.assertRaises(cantus.CantusError) as lctx:
                                ipc_todo_cli.request_app_key("todo", t0 + 90)
                            self.assertEqual(lctx.exception.status, cantus.CantusStatus.DECRYPTION_FAILED)

    def test_native_library_path_must_be_absolute(self) -> None:
        with self.assertRaises(OSError):
            cantus._resolve_lib_path("cantus_ffi.dll")
        with self.assertRaises(OSError):
            cantus._resolve_lib_path(os.path.join("relative", "libcantus_ffi.so"))
        saved = os.environ.pop("CANTUS_NATIVE_LIB", None)
        try:
            os.environ["CANTUS_NATIVE_LIB"] = "libcantus_ffi.so"
            with self.assertRaises(OSError):
                cantus._resolve_lib_path()
            del os.environ["CANTUS_NATIVE_LIB"]
            # Without the override only the file next to the package is considered.
            default = Path(cantus.__file__).resolve().parent / cantus._default_lib_name()
            if default.is_file():
                self.assertEqual(cantus._resolve_lib_path(), default)
            else:
                with self.assertRaises(OSError):
                    cantus._resolve_lib_path()
        finally:
            os.environ.pop("CANTUS_NATIVE_LIB", None)
            if saved is not None:
                os.environ["CANTUS_NATIVE_LIB"] = saved

    def test_secret_buffer_matches_utf8_and_wipes(self) -> None:
        for text in ["", "Strong!Pass99#Python", "p\u00e4ss\u20acw\u00f6rd \U0001f511"]:
            buf, n = cantus._secret_c_buf(text)
            self.assertEqual(bytes(buf[:n]), text.encode("utf-8"))
            cantus._wipe_c_buf(buf, n)
            self.assertEqual(bytes(buf), bytes(len(buf)))
        with self.assertRaises(ValueError):
            cantus._secret_c_buf("bad\ud800")

    def test_sealed_sqlite_clef_requires_passphrase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "clef.db")
            cantus.ClefService.open_sqlite_sealed(db, "correct horse battery").close()
            self.assertTrue(os.path.isfile(db + ".keys"))
            cantus.ClefService.open_sqlite_sealed(db, "correct horse battery").close()
            with self.assertRaises(cantus.CantusError):
                cantus.ClefService.open_sqlite_sealed(db, "wrong passphrase")
            with self.assertRaises(cantus.CantusError) as ctx:
                cantus.ClefService.open_sqlite_sealed(db, "")
            self.assertEqual(ctx.exception.status, cantus.CantusStatus.INVALID_ARGUMENT)


if __name__ == "__main__":
    unittest.main()
