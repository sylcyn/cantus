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


class _Native:
    def __init__(self, path: Optional[str] = None) -> None:
        lib_path = path or os.environ.get("CANTUS_NATIVE_LIB") or _default_lib_name()
        self.lib = ctypes.CDLL(str(Path(lib_path)))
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
        kit_b = printable_kit.encode("utf-8")
        out = ctypes.c_uint64(0)
        n.check(
            n.lib.cantus_recovery_kit_unwrap(
                kit_b, len(kit_b), wrapped, len(wrapped), ctypes.byref(out)
            )
        )
        return cls(out.value)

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
