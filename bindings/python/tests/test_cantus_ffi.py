"""Live FFI smoke test for Python Cantus bindings against cantus_ffi."""

import unittest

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


if __name__ == "__main__":
    unittest.main()
