"""Zero-dependency Python ctypes bindings for the unified Cantus native binary."""

from __future__ import annotations

import ctypes
import os
import sys
from enum import IntEnum
from pathlib import Path
from typing import Optional


EXPECTED_ABI_VERSION = 1


class CantusStatus(IntEnum):
    OK = 0
    INVALID_ARGUMENT = 1
    INVALID_HANDLE = 2
    CRYPTO_ERROR = 3
    DECRYPTION_FAILED = 4
    NOT_FOUND = 5
    INTERNAL_PANIC = 99


class PaddingProfile(IntEnum):
    EXACT = 0
    BUCKET_256 = 1
    BUCKET_4K = 2


class CantusError(Exception):
    def __init__(self, status: CantusStatus, message: str) -> None:
        super().__init__(f"Cantus error ({status.name}): {message}")
        self.status = status


class _CantusBuffer(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


def _default_lib_name() -> str:
    if sys.platform == "win32":
        return "cantus_ffi.dll"
    if sys.platform == "darwin":
        return "libcantus_ffi.dylib"
    return "libcantus_ffi.so"


def _resolve_lib_path(path: Optional[str] = None) -> Path:
    """Returns the absolute path the native library is loaded from.

    The library is only ever loaded from an absolute path, never by bare name, so the OS
    library search order (current directory, PATH, LD_LIBRARY_PATH) is never consulted. By
    default that path is the platform library file next to this package's ``__init__.py``.

    ``CANTUS_NATIVE_LIB`` is a development override: when set it must be an absolute path to
    the library file. A relative value is rejected, not resolved. Anything able to set this
    variable for the process chooses the code that gets loaded, so do not set it in production
    environments.
    """
    override = path or os.environ.get("CANTUS_NATIVE_LIB")
    if override:
        lib_path = Path(override)
        if not lib_path.is_absolute():
            raise OSError(
                "CANTUS_NATIVE_LIB must be an absolute path to the cantus_ffi library; "
                f"refusing relative value {override!r}"
            )
    else:
        lib_path = Path(__file__).resolve().parent / _default_lib_name()
    if not lib_path.is_file():
        raise OSError(f"Cantus native library not found at {lib_path}")
    return lib_path


class _Native:
    def __init__(self, path: Optional[str] = None) -> None:
        self.lib = ctypes.CDLL(str(_resolve_lib_path(path)))
        self._bind()
        abi = self.lib.cantus_abi_version()
        if abi != EXPECTED_ABI_VERSION:
            raise CantusError(
                CantusStatus.INVALID_ARGUMENT,
                f"Native ABI mismatch: expected {EXPECTED_ABI_VERSION}, got {abi}",
            )

    def _bind(self) -> None:
        buf_p = ctypes.POINTER(_CantusBuffer)
        u8_p = ctypes.c_char_p
        u64_p = ctypes.POINTER(ctypes.c_uint64)

        self.lib.cantus_abi_version.restype = ctypes.c_uint32
        self.lib.cantus_version_four_part.argtypes = [buf_p]
        self.lib.cantus_version_four_part.restype = ctypes.c_int32
        self.lib.cantus_version_info_string.argtypes = [buf_p]
        self.lib.cantus_version_info_string.restype = ctypes.c_int32
        self.lib.cantus_last_error.argtypes = [buf_p]
        self.lib.cantus_last_error.restype = ctypes.c_int32
        self.lib.cantus_buffer_free.argtypes = [buf_p]
        self.lib.cantus_buffer_free.restype = None
        self.lib.cantus_handle_free.argtypes = [ctypes.c_uint64]
        self.lib.cantus_handle_free.restype = ctypes.c_int32

        self.lib.cantus_master_key_generate.argtypes = [u64_p]
        self.lib.cantus_master_key_generate.restype = ctypes.c_int32
        self.lib.cantus_master_key_derive_app_key.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, u8_p, ctypes.c_size_t, u64_p,
        ]
        self.lib.cantus_master_key_derive_app_key.restype = ctypes.c_int32
        self.lib.cantus_vault_seal_for_app.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, u8_p, ctypes.c_uint64,
            u8_p, ctypes.c_size_t, ctypes.c_uint8, buf_p,
        ]
        self.lib.cantus_vault_seal_for_app.restype = ctypes.c_int32
        self.lib.cantus_vault_open_for_app.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, u8_p, ctypes.c_uint64,
            u8_p, ctypes.c_size_t, buf_p,
        ]
        self.lib.cantus_vault_open_for_app.restype = ctypes.c_int32
        self.lib.cantus_recovery_kit_create_and_wrap.argtypes = [
            ctypes.c_uint64, buf_p, buf_p,
        ]
        self.lib.cantus_recovery_kit_create_and_wrap.restype = ctypes.c_int32
        self.lib.cantus_recovery_kit_unwrap.argtypes = [
            u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t, u64_p,
        ]
        self.lib.cantus_recovery_kit_unwrap.restype = ctypes.c_int32

        self.lib.cantus_keysig_new.argtypes = [u64_p]
        self.lib.cantus_keysig_new.restype = ctypes.c_int32
        self.lib.cantus_keysig_assign_user_role.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t,
        ]
        self.lib.cantus_keysig_assign_user_role.restype = ctypes.c_int32
        self.lib.cantus_keysig_revoke_user_role.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t,
        ]
        self.lib.cantus_keysig_revoke_user_role.restype = ctypes.c_int32
        self.lib.cantus_keysig_add_role_policy.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t, ctypes.c_uint8,
            u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t,
            u8_p, ctypes.c_size_t, ctypes.c_uint8,
        ]
        self.lib.cantus_keysig_add_role_policy.restype = ctypes.c_int32
        self.lib.cantus_keysig_evaluate.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, u8_p,
            u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t,
            u8_p, ctypes.c_size_t, u8_p, ctypes.POINTER(ctypes.c_uint8),
        ]
        self.lib.cantus_keysig_evaluate.restype = ctypes.c_int32

        # Stream (0x02) Hybrid PQ continuous ratchet
        self.lib.cantus_stream_create_pair.argtypes = [u8_p, u8_p, u8_p, u64_p, u64_p]
        self.lib.cantus_stream_create_pair.restype = ctypes.c_int32
        self.lib.cantus_stream_seal.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t, ctypes.c_uint8, buf_p,
        ]
        self.lib.cantus_stream_seal.restype = ctypes.c_int32
        self.lib.cantus_stream_open.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t, buf_p,
        ]
        self.lib.cantus_stream_open.restype = ctypes.c_int32

        # Clef zero-knowledge identity
        self.lib.cantus_clef_new_memory.argtypes = [ctypes.c_uint8, u64_p]
        self.lib.cantus_clef_new_memory.restype = ctypes.c_int32
        self.lib.cantus_clef_open_sqlite_sealed.argtypes = [
            u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t, ctypes.c_uint8, u64_p,
        ]
        self.lib.cantus_clef_open_sqlite_sealed.restype = ctypes.c_int32
        self.lib.cantus_clef_register_user.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, u8_p, ctypes.c_size_t,
            u8_p, ctypes.c_size_t, ctypes.c_uint64, u8_p, u64_p, buf_p,
        ]
        self.lib.cantus_clef_register_user.restype = ctypes.c_int32
        self.lib.cantus_clef_login_password.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t,
            ctypes.c_int64, ctypes.c_uint64, buf_p, u64_p,
        ]
        self.lib.cantus_clef_login_password.restype = ctypes.c_int32
        self.lib.cantus_clef_verify_token.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t, ctypes.c_uint64, u8_p,
        ]
        self.lib.cantus_clef_verify_token.restype = ctypes.c_int32

        # Cadence offline-first CRDT engine & blind relay
        self.lib.cantus_cadence_new_memory.argtypes = [
            u8_p, u8_p, u8_p, ctypes.c_uint64, u64_p,
        ]
        self.lib.cantus_cadence_new_memory.restype = ctypes.c_int32
        self.lib.cantus_cadence_relay_new.argtypes = [u64_p]
        self.lib.cantus_cadence_relay_new.restype = ctypes.c_int32
        self.lib.cantus_cadence_set_text_field.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t,
            u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t, ctypes.c_uint64,
        ]
        self.lib.cantus_cadence_set_text_field.restype = ctypes.c_int32
        self.lib.cantus_cadence_get_text_field.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t, buf_p,
        ]
        self.lib.cantus_cadence_get_text_field.restype = ctypes.c_int32
        self.lib.cantus_cadence_insert_collab_text.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t,
            u8_p, ctypes.c_size_t, ctypes.c_size_t, u8_p, ctypes.c_size_t, ctypes.c_uint64,
        ]
        self.lib.cantus_cadence_insert_collab_text.restype = ctypes.c_int32
        self.lib.cantus_cadence_soft_delete.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t, ctypes.c_uint64,
        ]
        self.lib.cantus_cadence_soft_delete.restype = ctypes.c_int32
        self.lib.cantus_cadence_restore.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t, ctypes.c_uint64,
        ]
        self.lib.cantus_cadence_restore.restype = ctypes.c_int32
        self.lib.cantus_cadence_shred.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t, ctypes.c_uint64,
        ]
        self.lib.cantus_cadence_shred.restype = ctypes.c_int32
        self.lib.cantus_cadence_record_status.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, ctypes.POINTER(ctypes.c_uint8),
        ]
        self.lib.cantus_cadence_record_status.restype = ctypes.c_int32
        self.lib.cantus_cadence_sync_with_relay.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, ctypes.c_size_t,
            ctypes.c_uint64, ctypes.c_uint64, u64_p, u64_p,
        ]
        self.lib.cantus_cadence_sync_with_relay.restype = ctypes.c_int32

        # Live Encrypted TCP Echo & Mode 2 Local OS IPC
        self.lib.cantus_echo_start_in_memory.argtypes = [
            u8_p, ctypes.c_size_t, u64_p, buf_p, u8_p,
        ]
        self.lib.cantus_echo_start_in_memory.restype = ctypes.c_int32
        self.lib.cantus_echo_connect.argtypes = [
            u8_p, ctypes.c_size_t, u8_p, u64_p,
        ]
        self.lib.cantus_echo_connect.restype = ctypes.c_int32
        self.lib.cantus_echo_client_server_version.argtypes = [
            ctypes.c_uint64, buf_p,
        ]
        self.lib.cantus_echo_client_server_version.restype = ctypes.c_int32
        self.lib.cantus_echo_client_register_user_with_invite.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t,
            u8_p, ctypes.c_uint64, ctypes.c_char_p, u64_p, buf_p,
        ]
        self.lib.cantus_echo_client_register_user_with_invite.restype = ctypes.c_int32
        self.lib.cantus_echo_issue_registration_invite.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, ctypes.c_uint64, ctypes.c_char_p,
        ]
        self.lib.cantus_echo_issue_registration_invite.restype = ctypes.c_int32
        self.lib.cantus_echo_client_login_password.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, ctypes.c_size_t, u8_p, ctypes.c_size_t,
            ctypes.c_int64, buf_p, u64_p,
        ]
        self.lib.cantus_echo_client_login_password.restype = ctypes.c_int32
        self.lib.cantus_echo_client_authenticate.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t,
        ]
        self.lib.cantus_echo_client_authenticate.restype = ctypes.c_int32
        self.lib.cantus_cadence_sync_with_echo.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, u8_p, ctypes.c_size_t,
            ctypes.c_uint64, ctypes.c_uint64, u64_p, u64_p,
        ]
        self.lib.cantus_cadence_sync_with_echo.restype = ctypes.c_int32
        self.lib.cantus_ipc_server_start_unlocked.argtypes = [
            ctypes.c_uint64, u8_p, u8_p, u8_p,
            ctypes.c_uint64, ctypes.c_uint64, u64_p, buf_p,
        ]
        self.lib.cantus_ipc_server_start_unlocked.restype = ctypes.c_int32
        self.lib.cantus_ipc_server_issue_app_descriptor.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t, buf_p,
        ]
        self.lib.cantus_ipc_server_issue_app_descriptor.restype = ctypes.c_int32
        self.lib.cantus_ipc_server_revoke_app_token.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint8),
        ]
        self.lib.cantus_ipc_server_revoke_app_token.restype = ctypes.c_int32
        self.lib.cantus_ipc_client_connect.argtypes = [
            u8_p, ctypes.c_size_t, u64_p,
        ]
        self.lib.cantus_ipc_client_connect.restype = ctypes.c_int32
        self.lib.cantus_ipc_client_request_app_key.argtypes = [
            ctypes.c_uint64, u8_p, ctypes.c_size_t, ctypes.c_uint64, u64_p, buf_p,
        ]
        self.lib.cantus_ipc_client_request_app_key.restype = ctypes.c_int32
        self.lib.cantus_ipc_client_lock.argtypes = [ctypes.c_uint64]
        self.lib.cantus_ipc_client_lock.restype = ctypes.c_int32

    def take_and_free(self, buf: _CantusBuffer) -> bytes:
        try:
            if not buf.ptr or buf.len == 0:
                return b""
            return ctypes.string_at(buf.ptr, buf.len)
        finally:
            self.lib.cantus_buffer_free(ctypes.byref(buf))

    def check(self, raw_status: int) -> None:
        status = CantusStatus(raw_status)
        if status == CantusStatus.OK:
            return
        err_buf = _CantusBuffer()
        detail = ""
        if self.lib.cantus_last_error(ctypes.byref(err_buf)) == CantusStatus.OK:
            detail = self.take_and_free(err_buf).decode("utf-8", errors="replace")
        raise CantusError(status, detail)


_INSTANCE: Optional[_Native] = None


def _native() -> _Native:
    global _INSTANCE
    if _INSTANCE is None:
        _INSTANCE = _Native()
    return _INSTANCE


def abi_version() -> int:
    return int(_native().lib.cantus_abi_version())


def four_part_version() -> str:
    n = _native()
    buf = _CantusBuffer()
    n.check(n.lib.cantus_version_four_part(ctypes.byref(buf)))
    return n.take_and_free(buf).decode("utf-8")


def version_info_string() -> str:
    n = _native()
    buf = _CantusBuffer()
    n.check(n.lib.cantus_version_info_string(ctypes.byref(buf)))
    return n.take_and_free(buf).decode("utf-8")


def _check_id16(val: bytes, name: str) -> bytes:
    if len(val) != 16:
        raise ValueError(f"{name} must be exactly 16 bytes")
    return val


def _zero_bytearray(buf: bytearray) -> None:
    for idx in range(len(buf)):
        buf[idx] = 0


def _secret_c_buf(text: str) -> tuple[ctypes.Array, int]:
    """Encodes a secret as UTF-8 directly into a mutable buffer and returns ``(buffer, length)``.

    ``str.encode`` would leave the secret in an immutable ``bytes`` object that cannot be
    cleared, so the code points are encoded one at a time into a preallocated ``bytearray``.
    The returned ctypes array shares that bytearray's memory (no further copy); callers pass it
    to the native call and clear it with ``_wipe_c_buf`` in a ``finally`` block.
    """
    raw = bytearray(max(1, 4 * len(text)))
    n = 0
    try:
        for ch in text:
            cp = ord(ch)
            if cp < 0x80:
                raw[n] = cp
                n += 1
            elif cp < 0x800:
                raw[n] = 0xC0 | (cp >> 6)
                raw[n + 1] = 0x80 | (cp & 0x3F)
                n += 2
            elif cp < 0x10000:
                if 0xD800 <= cp <= 0xDFFF:
                    raise ValueError("secret text contains an unpaired surrogate")
                raw[n] = 0xE0 | (cp >> 12)
                raw[n + 1] = 0x80 | ((cp >> 6) & 0x3F)
                raw[n + 2] = 0x80 | (cp & 0x3F)
                n += 3
            else:
                raw[n] = 0xF0 | (cp >> 18)
                raw[n + 1] = 0x80 | ((cp >> 12) & 0x3F)
                raw[n + 2] = 0x80 | ((cp >> 6) & 0x3F)
                raw[n + 3] = 0x80 | (cp & 0x3F)
                n += 4
    except BaseException:
        _zero_bytearray(raw)
        raise
    return (ctypes.c_char * len(raw)).from_buffer(raw), n


def _wipe_c_buf(cbuf: ctypes.Array, n: int) -> None:
    if n > 0:
        ctypes.memset(cbuf, 0, n)


class _ManagedHandle:
    def __init__(self, handle: int) -> None:
        self._handle = handle

    @property
    def raw(self) -> int:
        if self._handle == 0:
            raise CantusError(CantusStatus.INVALID_HANDLE, "handle already closed")
        return self._handle

    def close(self) -> None:
        if self._handle != 0:
            h = self._handle
            self._handle = 0
            _native().lib.cantus_handle_free(h)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        if getattr(self, "_handle", 0) != 0:
            try:
                self.close()
            except Exception:
                pass


class AppKey(_ManagedHandle):
    """Per-app HKDF-isolated key trapped inside Rust memory."""

    def seal(
        self,
        opus_id: bytes,
        octave_id: bytes,
        record_id: bytes,
        version: int,
        plaintext: bytes,
        padding: PaddingProfile = PaddingProfile.BUCKET_4K,
    ) -> bytes:
        n = _native()
        out = _CantusBuffer()
        n.check(
            n.lib.cantus_vault_seal_for_app(
                self.raw,
                _check_id16(opus_id, "opus_id"),
                _check_id16(octave_id, "octave_id"),
                _check_id16(record_id, "record_id"),
                version,
                plaintext,
                len(plaintext),
                int(padding),
                ctypes.byref(out),
            )
        )
        return n.take_and_free(out)

    def open(
        self,
        opus_id: bytes,
        octave_id: bytes,
        record_id: bytes,
        version: int,
        envelope: bytes,
    ) -> bytes:
        n = _native()
        out = _CantusBuffer()
        n.check(
            n.lib.cantus_vault_open_for_app(
                self.raw,
                _check_id16(opus_id, "opus_id"),
                _check_id16(octave_id, "octave_id"),
                _check_id16(record_id, "record_id"),
                version,
                envelope,
                len(envelope),
                ctypes.byref(out),
            )
        )
        return n.take_and_free(out)


class MasterKey(_ManagedHandle):
    """Root UserMasterKey trapped inside Rust locked memory."""

    @classmethod
    def generate(cls) -> "MasterKey":
        n = _native()
        out = ctypes.c_uint64(0)
        n.check(n.lib.cantus_master_key_generate(ctypes.byref(out)))
        return cls(out.value)

    @classmethod
    def recover(cls, printable_kit: str, wrapped: bytes) -> "MasterKey":
        n = _native()
        kit_buf, kit_len = _secret_c_buf(printable_kit)
        out = ctypes.c_uint64(0)
        try:
            n.check(
                n.lib.cantus_recovery_kit_unwrap(
                    kit_buf, kit_len, wrapped, len(wrapped), ctypes.byref(out)
                )
            )
            return cls(out.value)
        finally:
            _wipe_c_buf(kit_buf, kit_len)

    def derive_app_key(self, opus_id: bytes, octave_id: bytes, app_id: str) -> AppKey:
        n = _native()
        app_b = app_id.encode("utf-8")
        out = ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_master_key_derive_app_key(
                self.raw,
                _check_id16(opus_id, "opus_id"),
                _check_id16(octave_id, "octave_id"),
                app_b,
                len(app_b),
                ctypes.byref(out),
            )
        )
        return AppKey(out.value)

    def create_recovery_kit(self) -> tuple[str, bytes]:
        n = _native()
        kit_buf = _CantusBuffer()
        wrap_buf = _CantusBuffer()
        n.check(
            n.lib.cantus_recovery_kit_create_and_wrap(
                self.raw, ctypes.byref(kit_buf), ctypes.byref(wrap_buf)
            )
        )
        return n.take_and_free(kit_buf).decode("utf-8"), n.take_and_free(wrap_buf)


class PolicyEngine(_ManagedHandle):
    """Offline dynamic RBAC / ABAC PolicyEngine."""

    def __init__(self) -> None:
        n = _native()
        out = ctypes.c_uint64(0)
        n.check(n.lib.cantus_keysig_new(ctypes.byref(out)))
        super().__init__(out.value)

    def assign_user_role(self, user_id: bytes, role: str) -> None:
        n = _native()
        rb = role.encode("utf-8")
        n.check(n.lib.cantus_keysig_assign_user_role(self.raw, _check_id16(user_id, "user_id"), rb, len(rb)))

    def revoke_user_role(self, user_id: bytes, role: str) -> None:
        n = _native()
        rb = role.encode("utf-8")
        n.check(n.lib.cantus_keysig_revoke_user_role(self.raw, _check_id16(user_id, "user_id"), rb, len(rb)))

    def add_role_policy(
        self,
        policy_id: str,
        allow: bool,
        role: str,
        action: str,
        resource_type: str,
        require_same_octave: bool = True,
    ) -> None:
        n = _native()
        pid, rb, ab, rtb = (
            policy_id.encode("utf-8"),
            role.encode("utf-8"),
            action.encode("utf-8"),
            resource_type.encode("utf-8"),
        )
        n.check(
            n.lib.cantus_keysig_add_role_policy(
                self.raw,
                pid, len(pid),
                1 if allow else 0,
                rb, len(rb),
                ab, len(ab),
                rtb, len(rtb),
                1 if require_same_octave else 0,
            )
        )

    def evaluate(
        self,
        user_id: bytes,
        opus_id: bytes,
        principal_octave: bytes,
        action: str,
        resource_type: str,
        resource_id: str,
        resource_octave: bytes,
    ) -> bool:
        n = _native()
        ab, rtb, ridb = (
            action.encode("utf-8"),
            resource_type.encode("utf-8"),
            resource_id.encode("utf-8"),
        )
        out = ctypes.c_uint8(0)
        n.check(
            n.lib.cantus_keysig_evaluate(
                self.raw,
                _check_id16(user_id, "user_id"),
                _check_id16(opus_id, "opus_id"),
                _check_id16(principal_octave, "principal_octave"),
                ab, len(ab),
                rtb, len(rtb),
                ridb, len(ridb),
                _check_id16(resource_octave, "resource_octave"),
                ctypes.byref(out),
            )
        )
        return out.value != 0


DEFAULT_ID = bytes([0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1])


class StreamSession(_ManagedHandle):
    """Continuous forward-secret Hybrid PQ Stream (0x02) ratcheting session."""

    @classmethod
    def create_pair(
        cls, opus_id: bytes, octave_id: bytes, group_id: bytes
    ) -> tuple["StreamSession", "StreamSession"]:
        n = _native()
        h0, h1 = ctypes.c_uint64(0), ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_stream_create_pair(
                _check_id16(opus_id, "opus_id"),
                _check_id16(octave_id, "octave_id"),
                _check_id16(group_id, "group_id"),
                ctypes.byref(h0),
                ctypes.byref(h1),
            )
        )
        return cls(h0.value), cls(h1.value)

    def seal(self, plaintext: bytes, padding: PaddingProfile = PaddingProfile.BUCKET_256) -> bytes:
        n = _native()
        out = _CantusBuffer()
        n.check(n.lib.cantus_stream_seal(self.raw, plaintext, len(plaintext), int(padding), ctypes.byref(out)))
        return n.take_and_free(out)

    def open(self, envelope: bytes) -> bytes:
        n = _native()
        out = _CantusBuffer()
        n.check(n.lib.cantus_stream_open(self.raw, envelope, len(envelope), ctypes.byref(out)))
        return n.take_and_free(out)


class ClefService(_ManagedHandle):
    """Zero-knowledge Clef identity service backed by Rust."""

    @classmethod
    def create_in_memory(cls, fast_test_kdf: bool = False) -> "ClefService":
        n = _native()
        out = ctypes.c_uint64(0)
        n.check(n.lib.cantus_clef_new_memory(1 if fast_test_kdf else 0, ctypes.byref(out)))
        return cls(out.value)

    @classmethod
    def open_sqlite_sealed(
        cls, db_path: str, passphrase: str, fast_test_kdf: bool = False
    ) -> "ClefService":
        """Opens a persistent SQLite-backed service whose sidecar key file is passphrase-sealed.

        The service's signing key, TOTP sealing key and OPAQUE setup live in ``<db_path>.keys``,
        encrypted under ``passphrase``. A missing sidecar is created sealed; an existing one must
        unseal with the same non-empty passphrase, otherwise ``CantusError`` is raised.
        """
        n = _native()
        pb = db_path.encode("utf-8")
        pass_buf, pass_len = _secret_c_buf(passphrase)
        out = ctypes.c_uint64(0)
        try:
            n.check(
                n.lib.cantus_clef_open_sqlite_sealed(
                    pb, len(pb), pass_buf, pass_len,
                    1 if fast_test_kdf else 0, ctypes.byref(out),
                )
            )
            return cls(out.value)
        finally:
            _wipe_c_buf(pass_buf, pass_len)

    def register_user(
        self, opus_id: bytes, octave_id: bytes, username: str, password: str, now_ms: int
    ) -> tuple[bytes, MasterKey, str]:
        n = _native()
        ub = username.encode("utf-8")
        pb_buf, pb_len = _secret_c_buf(password)
        uid_buf = ctypes.create_string_buffer(16)
        mk_out = ctypes.c_uint64(0)
        kit_buf = _CantusBuffer()
        try:
            n.check(
                n.lib.cantus_clef_register_user(
                    self.raw,
                    _check_id16(opus_id, "opus_id"),
                    _check_id16(octave_id, "octave_id"),
                    ub, len(ub), pb_buf, pb_len, now_ms,
                    uid_buf, ctypes.byref(mk_out), ctypes.byref(kit_buf),
                )
            )
            return uid_buf.raw, MasterKey(mk_out.value), n.take_and_free(kit_buf).decode("utf-8")
        finally:
            _wipe_c_buf(pb_buf, pb_len)

    def login_password(
        self, opus_id: bytes, username: str, password: str, now_ms: int, totp_code: Optional[int] = None
    ) -> tuple[bytes, MasterKey]:
        n = _native()
        ub = username.encode("utf-8")
        pb_buf, pb_len = _secret_c_buf(password)
        tok_buf = _CantusBuffer()
        mk_out = ctypes.c_uint64(0)
        try:
            n.check(
                n.lib.cantus_clef_login_password(
                    self.raw,
                    _check_id16(opus_id, "opus_id"),
                    ub, len(ub), pb_buf, pb_len,
                    -1 if totp_code is None else totp_code,
                    now_ms, ctypes.byref(tok_buf), ctypes.byref(mk_out),
                )
            )
            return n.take_and_free(tok_buf), MasterKey(mk_out.value)
        finally:
            _wipe_c_buf(pb_buf, pb_len)

    def verify_token(self, token_bytes: bytes, now_ms: int) -> bytes:
        n = _native()
        uid_buf = ctypes.create_string_buffer(16)
        n.check(n.lib.cantus_clef_verify_token(self.raw, token_bytes, len(token_bytes), now_ms, uid_buf))
        return uid_buf.raw


class BlindRelay(_ManagedHandle):
    """In-memory blind Cadence relay hub."""

    def __init__(self) -> None:
        n = _native()
        out = ctypes.c_uint64(0)
        n.check(n.lib.cantus_cadence_relay_new(ctypes.byref(out)))
        super().__init__(out.value)


class CadenceEngine(_ManagedHandle):
    """Offline-first CRDT field & collaborative text engine."""

    @classmethod
    def create_in_memory(
        cls, opus_id: bytes, octave_id: bytes, device_id: bytes, now_ms: int
    ) -> "CadenceEngine":
        n = _native()
        out = ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_cadence_new_memory(
                _check_id16(opus_id, "opus_id"),
                _check_id16(octave_id, "octave_id"),
                _check_id16(device_id, "device_id"),
                now_ms, ctypes.byref(out),
            )
        )
        return cls(out.value)

    def set_text_field(
        self, app_key: AppKey, record_id: bytes, collection: str, field: str, value: str, now_ms: int
    ) -> None:
        n = _native()
        cb, fb, vb = collection.encode("utf-8"), field.encode("utf-8"), value.encode("utf-8")
        n.check(
            n.lib.cantus_cadence_set_text_field(
                self.raw, app_key.raw, _check_id16(record_id, "record_id"),
                cb, len(cb), fb, len(fb), vb, len(vb), now_ms,
            )
        )

    def get_text_field(self, app_key: AppKey, record_id: bytes, field: str) -> str:
        n = _native()
        fb = field.encode("utf-8")
        out = _CantusBuffer()
        n.check(
            n.lib.cantus_cadence_get_text_field(
                self.raw, app_key.raw, _check_id16(record_id, "record_id"), fb, len(fb), ctypes.byref(out)
            )
        )
        return n.take_and_free(out).decode("utf-8")

    def insert_collab_text(
        self, app_key: AppKey, record_id: bytes, collection: str, field: str, pos: int, text: str, now_ms: int
    ) -> None:
        n = _native()
        cb, fb, tb = collection.encode("utf-8"), field.encode("utf-8"), text.encode("utf-8")
        n.check(
            n.lib.cantus_cadence_insert_collab_text(
                self.raw, app_key.raw, _check_id16(record_id, "record_id"),
                cb, len(cb), fb, len(fb), pos, tb, len(tb), now_ms,
            )
        )

    def soft_delete(self, app_key: AppKey, record_id: bytes, collection: str, now_ms: int) -> None:
        n = _native()
        cb = collection.encode("utf-8")
        n.check(n.lib.cantus_cadence_soft_delete(self.raw, app_key.raw, _check_id16(record_id, "record_id"), cb, len(cb), now_ms))

    def restore(self, app_key: AppKey, record_id: bytes, collection: str, now_ms: int) -> None:
        n = _native()
        cb = collection.encode("utf-8")
        n.check(n.lib.cantus_cadence_restore(self.raw, app_key.raw, _check_id16(record_id, "record_id"), cb, len(cb), now_ms))

    def shred(self, app_key: AppKey, record_id: bytes, collection: str, now_ms: int) -> None:
        n = _native()
        cb = collection.encode("utf-8")
        n.check(n.lib.cantus_cadence_shred(self.raw, app_key.raw, _check_id16(record_id, "record_id"), cb, len(cb), now_ms))

    def record_status(self, app_key: AppKey, record_id: bytes) -> int:
        n = _native()
        out = ctypes.c_uint8(0)
        n.check(n.lib.cantus_cadence_record_status(self.raw, app_key.raw, _check_id16(record_id, "record_id"), ctypes.byref(out)))
        return int(out.value)

    def sync_with(self, relay: BlindRelay, cursor: str, app_key: AppKey, now_ms: int) -> tuple[int, int]:
        n = _native()
        cb = cursor.encode("utf-8")
        pushed, applied = ctypes.c_uint64(0), ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_cadence_sync_with_relay(
                self.raw, relay.raw, cb, len(cb), app_key.raw, now_ms,
                ctypes.byref(pushed), ctypes.byref(applied),
            )
        )
        return int(pushed.value), int(applied.value)

    def sync_with_echo(
        self, broker_client: "EchoClient", cursor: str, app_key: AppKey, now_ms: int
    ) -> tuple[int, int]:
        n = _native()
        cb = cursor.encode("utf-8")
        pushed, applied = ctypes.c_uint64(0), ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_cadence_sync_with_echo(
                self.raw, broker_client.raw, cb, len(cb), app_key.raw, now_ms,
                ctypes.byref(pushed), ctypes.byref(applied),
            )
        )
        return int(pushed.value), int(applied.value)


class EchoServer(_ManagedHandle):
    """Live encrypted TCP Cantus EchoServer (Fermata Noise transport)."""

    def __init__(self, handle: int, local_addr: str, node_verifying_key: bytes) -> None:
        super().__init__(handle)
        self.local_addr = local_addr
        self.node_verifying_key = node_verifying_key

    @classmethod
    def start_in_memory(cls, bind_addr: str = "127.0.0.1:0") -> "EchoServer":
        n = _native()
        bb = bind_addr.encode("utf-8")
        out_h = ctypes.c_uint64(0)
        addr_buf = _CantusBuffer()
        vk_buf = ctypes.create_string_buffer(32)
        n.check(
            n.lib.cantus_echo_start_in_memory(
                bb, len(bb), ctypes.byref(out_h), ctypes.byref(addr_buf), vk_buf
            )
        )
        addr = n.take_and_free(addr_buf).decode("utf-8")
        return cls(out_h.value, addr, vk_buf.raw)

    def issue_registration_invite(self, opus_id: bytes, octave_id: bytes, ttl_ms: int) -> bytes:
        """Mints a single-use 32-byte invite for registering one user into ``(opus, octave)``."""
        n = _native()
        out = ctypes.create_string_buffer(32)
        n.check(
            n.lib.cantus_echo_issue_registration_invite(
                self.raw, _check_id16(opus_id, "opus_id"), _check_id16(octave_id, "octave_id"),
                ttl_ms, out,
            )
        )
        return out.raw


class EchoClient(_ManagedHandle):
    """Live encrypted TCP client connected to a Cantus EchoServer."""

    @classmethod
    def connect(
        cls, addr: str, expected_node_verifying_key: bytes
    ) -> "EchoClient":
        n = _native()
        if not isinstance(expected_node_verifying_key, (bytes, bytearray)) or len(expected_node_verifying_key) != 32:
            raise ValueError("expected_node_verifying_key must be exactly 32 bytes")
        ab = addr.encode("utf-8")
        out_h = ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_echo_connect(
                ab, len(ab), bytes(expected_node_verifying_key), ctypes.byref(out_h)
            )
        )
        return cls(out_h.value)

    def server_version(self) -> str:
        n = _native()
        out = _CantusBuffer()
        n.check(n.lib.cantus_echo_client_server_version(self.raw, ctypes.byref(out)))
        return n.take_and_free(out).decode("utf-8")

    def register_user(
        self, opus_id: bytes, octave_id: bytes, username: str, password: str, now_ms: int,
        invite: Optional[bytes] = None,
    ) -> tuple[bytes, MasterKey, str]:
        """Registers a user. ``invite`` is the single-use 32-byte token an invite-only relay
        requires, and the only way to join an Octave that already exists."""
        n = _native()
        if invite is not None and (not isinstance(invite, (bytes, bytearray)) or len(invite) != 32):
            raise ValueError("invite must be exactly 32 bytes")
        ub = username.encode("utf-8")
        pb_buf, pb_len = _secret_c_buf(password)
        uid_buf = ctypes.create_string_buffer(16)
        mk_out = ctypes.c_uint64(0)
        kit_buf = _CantusBuffer()
        try:
            n.check(
                n.lib.cantus_echo_client_register_user_with_invite(
                    self.raw,
                    _check_id16(opus_id, "opus_id"),
                    _check_id16(octave_id, "octave_id"),
                    ub, len(ub), pb_buf, pb_len,
                    None if invite is None else bytes(invite), now_ms,
                    uid_buf, ctypes.byref(mk_out), ctypes.byref(kit_buf),
                )
            )
            return uid_buf.raw, MasterKey(mk_out.value), n.take_and_free(kit_buf).decode("utf-8")
        finally:
            _wipe_c_buf(pb_buf, pb_len)

    def login_password(
        self, opus_id: bytes, username: str, password: str, totp_code: Optional[int] = None
    ) -> tuple[bytes, MasterKey]:
        n = _native()
        ub = username.encode("utf-8")
        pb_buf, pb_len = _secret_c_buf(password)
        tok_buf = _CantusBuffer()
        mk_out = ctypes.c_uint64(0)
        try:
            n.check(
                n.lib.cantus_echo_client_login_password(
                    self.raw,
                    _check_id16(opus_id, "opus_id"),
                    ub, len(ub), pb_buf, pb_len,
                    -1 if totp_code is None else totp_code,
                    ctypes.byref(tok_buf), ctypes.byref(mk_out),
                )
            )
            return n.take_and_free(tok_buf), MasterKey(mk_out.value)
        finally:
            _wipe_c_buf(pb_buf, pb_len)

    def authenticate(self, token_bytes: bytes) -> None:
        n = _native()
        n.check(n.lib.cantus_echo_client_authenticate(self.raw, token_bytes, len(token_bytes)))


class LocalIpcServer(_ManagedHandle):
    """Mode 2 cross-process local OS IPC vault daemon holding an unlocked UserMasterKey."""

    def __init__(self, handle: int, descriptor_bytes: bytes) -> None:
        super().__init__(handle)
        self._controller_descriptor: Optional[bytearray] = bytearray(descriptor_bytes)

    @classmethod
    def start_unlocked(
        cls,
        master_key: MasterKey,
        opus_id: bytes,
        octave_id: bytes,
        user_id: bytes,
        now_ms: int,
        ttl_ms: int = 3_600_000,
    ) -> "LocalIpcServer":
        n = _native()
        out_h = ctypes.c_uint64(0)
        desc_buf = _CantusBuffer()
        n.check(
            n.lib.cantus_ipc_server_start_unlocked(
                master_key.raw,
                _check_id16(opus_id, "opus_id"),
                _check_id16(octave_id, "octave_id"),
                _check_id16(user_id, "user_id"),
                now_ms,
                ttl_ms,
                ctypes.byref(out_h),
                ctypes.byref(desc_buf),
            )
        )
        return cls(out_h.value, n.take_and_free(desc_buf))

    def take_controller_descriptor(self) -> bytes:
        """Returns the privileged controller descriptor once and wipes the server's cached copy."""
        if self._controller_descriptor is None:
            raise RuntimeError("controller descriptor has already been taken or server is closed")
        out = bytes(self._controller_descriptor)
        _zero_bytearray(self._controller_descriptor)
        self._controller_descriptor = None
        return out

    def issue_app_descriptor(self, app_id: str) -> bytes:
        n = _native()
        ab = app_id.encode("utf-8")
        desc_buf = _CantusBuffer()
        n.check(
            n.lib.cantus_ipc_server_issue_app_descriptor(
                self.raw, ab, len(ab), ctypes.byref(desc_buf)
            )
        )
        return n.take_and_free(desc_buf)

    def revoke_app_token(self, app_id: str) -> bool:
        n = _native()
        ab = app_id.encode("utf-8")
        out_revoked = ctypes.c_uint8(0)
        n.check(
            n.lib.cantus_ipc_server_revoke_app_token(
                self.raw, ab, len(ab), ctypes.byref(out_revoked)
            )
        )
        return out_revoked.value != 0

    def close(self) -> None:
        if getattr(self, "_controller_descriptor", None) is not None:
            _zero_bytearray(self._controller_descriptor)
            self._controller_descriptor = None
        super().close()


class LocalIpcClient(_ManagedHandle):
    """Mode 2 cross-process local OS IPC client requesting isolated AppKeys."""

    @classmethod
    def connect(cls, descriptor_bytes: bytes) -> "LocalIpcClient":
        n = _native()
        out_h = ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_ipc_client_connect(
                descriptor_bytes, len(descriptor_bytes), ctypes.byref(out_h)
            )
        )
        return cls(out_h.value)

    def request_app_key(self, app_id: str, now_ms: int) -> tuple[AppKey, bytes]:
        n = _native()
        ab = app_id.encode("utf-8")
        out_ak = ctypes.c_uint64(0)
        tok_buf = _CantusBuffer()
        n.check(
            n.lib.cantus_ipc_client_request_app_key(
                self.raw, ab, len(ab), now_ms, ctypes.byref(out_ak), ctypes.byref(tok_buf)
            )
        )
        return AppKey(out_ak.value), n.take_and_free(tok_buf)

    def lock(self) -> None:
        n = _native()
        n.check(n.lib.cantus_ipc_client_lock(self.raw))
