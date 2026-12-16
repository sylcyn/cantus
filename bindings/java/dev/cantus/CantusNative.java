package dev.cantus;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/**
 * Java 22+ / OpenJDK 25 Foreign Function & Memory (FFM) bindings for the unified Cantus native library.
 *
 * All cryptographic keys remain trapped inside Rust memory behind AutoCloseable opaque handles.
 */
public final class CantusNative {
    public static final int EXPECTED_ABI_VERSION = 1;

    public static final int STATUS_OK = 0;
    public static final int STATUS_INVALID_ARGUMENT = 1;
    public static final int STATUS_INVALID_HANDLE = 2;
    public static final int STATUS_CRYPTO_ERROR = 3;
    public static final int STATUS_DECRYPTION_FAILED = 4;
    public static final int STATUS_NOT_FOUND = 5;

    public static final byte PADDING_EXACT = 0;
    public static final byte PADDING_BUCKET_256 = 1;
    public static final byte PADDING_BUCKET_4K = 2;

    public static final class CantusException extends RuntimeException {
        private final int status;

        public CantusException(int status, String message) {
            super("Cantus error (" + status + "): " + message);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    public record RecoveryBundle(String printableKit, byte[] wrappedMasterKey) {}

    private static final StructLayout BUFFER_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.ADDRESS.withName("ptr"),
        ValueLayout.JAVA_LONG.withName("len"),
        ValueLayout.JAVA_LONG.withName("cap")
    );

    private static final long OFFSET_PTR = BUFFER_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("ptr"));
    private static final long OFFSET_LEN = BUFFER_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("len"));

    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LOOKUP = loadLibrary();

    private static final MethodHandle FN_ABI_VERSION = downcall(
        "cantus_abi_version",
        FunctionDescriptor.of(ValueLayout.JAVA_INT)
    );
    private static final MethodHandle FN_VERSION_FOUR_PART = downcall(
        "cantus_version_four_part",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_VERSION_INFO_STRING = downcall(
        "cantus_version_info_string",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_LAST_ERROR = downcall(
        "cantus_last_error",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_BUFFER_FREE = downcall(
        "cantus_buffer_free",
        FunctionDescriptor.ofVoid(ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_HANDLE_FREE = downcall(
        "cantus_handle_free",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG)
    );
    private static final MethodHandle FN_MASTER_KEY_GEN = downcall(
        "cantus_master_key_generate",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_DERIVE_APP_KEY = downcall(
        "cantus_master_key_derive_app_key",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_VAULT_SEAL_APP = downcall(
        "cantus_vault_seal_for_app",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_BYTE,
            ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_VAULT_OPEN_APP = downcall(
        "cantus_vault_open_for_app",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_RECOVERY_CREATE = downcall(
        "cantus_recovery_kit_create_and_wrap",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_RECOVERY_UNWRAP = downcall(
        "cantus_recovery_kit_unwrap",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_KEYSIG_NEW = downcall(
        "cantus_keysig_new",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_KEYSIG_ASSIGN_ROLE = downcall(
        "cantus_keysig_assign_user_role",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG)
    );
    private static final MethodHandle FN_KEYSIG_REVOKE_ROLE = downcall(
        "cantus_keysig_revoke_user_role",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG)
    );
    private static final MethodHandle FN_KEYSIG_ADD_POLICY = downcall(
        "cantus_keysig_add_role_policy",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_BYTE,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_BYTE
        )
    );
    private static final MethodHandle FN_KEYSIG_EVALUATE = downcall(
        "cantus_keysig_evaluate",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS
        )
    );

    static {
        int actual = abiVersion();
        if (actual != EXPECTED_ABI_VERSION) {
            throw new CantusException(
                STATUS_INVALID_ARGUMENT,
                "Native ABI mismatch: expected " + EXPECTED_ABI_VERSION + ", got " + actual
            );
        }
    }

    private CantusNative() {}

    private static SymbolLookup loadLibrary() {
        String envPath = System.getenv("CANTUS_NATIVE_LIB");
        if (envPath != null && !envPath.isBlank()) {
            return SymbolLookup.libraryLookup(Path.of(envPath), Arena.global());
        }
        return SymbolLookup.libraryLookup(System.mapLibraryName("cantus_ffi"), Arena.global());
    }

    private static MethodHandle downcall(String name, FunctionDescriptor desc) {
        MemorySegment sym = LOOKUP.find(name)
            .orElseThrow(() -> new UnsatisfiedLinkError("Missing native symbol: " + name));
        return LINKER.downcallHandle(sym, desc);
    }

    private static byte[] takeAndFree(MemorySegment bufStruct) {
        try {
            MemorySegment ptr = bufStruct.get(ValueLayout.ADDRESS, OFFSET_PTR);
            long len = bufStruct.get(ValueLayout.JAVA_LONG, OFFSET_LEN);
            if (ptr.equals(MemorySegment.NULL) || len == 0) {
                return new byte[0];
            }
            return ptr.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
        } finally {
            try {
                FN_BUFFER_FREE.invokeExact(bufStruct);
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
    }

    private static void checkStatus(int status) {
        if (status == STATUS_OK) {
            return;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment errBuf = arena.allocate(BUFFER_LAYOUT);
            String detail = "";
            if ((int) FN_LAST_ERROR.invokeExact(errBuf) == STATUS_OK) {
                detail = new String(takeAndFree(errBuf), StandardCharsets.UTF_8);
            }
            throw new CantusException(status, detail);
        } catch (CantusException ex) {
            throw ex;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    private static MemorySegment copyBytes(Arena arena, byte[] data) {
        if (data.length == 0) {
            return MemorySegment.NULL;
        }
        MemorySegment seg = arena.allocate(data.length);
        MemorySegment.copy(data, 0, seg, ValueLayout.JAVA_BYTE, 0, data.length);
        return seg;
    }

    private static MemorySegment copyId16(Arena arena, byte[] id16) {
        if (id16.length != 16) {
            throw new IllegalArgumentException("Identifier must be exactly 16 bytes");
        }
        return copyBytes(arena, id16);
    }

    public static int abiVersion() {
        try {
            return (int) FN_ABI_VERSION.invokeExact();
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public static String fourPartVersion() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buf = arena.allocate(BUFFER_LAYOUT);
            checkStatus((int) FN_VERSION_FOUR_PART.invokeExact(buf));
            return new String(takeAndFree(buf), StandardCharsets.UTF_8);
        } catch (CantusException ex) {
            throw ex;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public static String versionInfoString() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buf = arena.allocate(BUFFER_LAYOUT);
            checkStatus((int) FN_VERSION_INFO_STRING.invokeExact(buf));
            return new String(takeAndFree(buf), StandardCharsets.UTF_8);
        } catch (CantusException ex) {
            throw ex;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public static abstract class ManagedHandle implements AutoCloseable {
        private long handle;

        protected ManagedHandle(long handle) {
            this.handle = handle;
        }

        protected long raw() {
            if (handle == 0) {
                throw new CantusException(STATUS_INVALID_HANDLE, "handle already closed");
            }
            return handle;
        }

        @Override
        public void close() {
            if (handle != 0) {
                long h = handle;
                handle = 0;
                try {
                    int _ = (int) FN_HANDLE_FREE.invokeExact(h);
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
            }
        }
    }

    public static final class AppKey extends ManagedHandle {
        private AppKey(long handle) { super(handle); }

        public byte[] seal(byte[] opusId, byte[] octaveId, byte[] recordId, long version, byte[] plaintext, byte padding) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment outBuf = arena.allocate(BUFFER_LAYOUT);
                int status = (int) FN_VAULT_SEAL_APP.invokeExact(
                    raw(),
                    copyId16(arena, opusId),
                    copyId16(arena, octaveId),
                    copyId16(arena, recordId),
                    version,
                    copyBytes(arena, plaintext),
                    (long) plaintext.length,
                    padding,
                    outBuf
                );
                checkStatus(status);
                return takeAndFree(outBuf);
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public byte[] open(byte[] opusId, byte[] octaveId, byte[] recordId, long version, byte[] envelope) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment outBuf = arena.allocate(BUFFER_LAYOUT);
                int status = (int) FN_VAULT_OPEN_APP.invokeExact(
                    raw(),
                    copyId16(arena, opusId),
                    copyId16(arena, octaveId),
                    copyId16(arena, recordId),
                    version,
                    copyBytes(arena, envelope),
                    (long) envelope.length,
                    outBuf
                );
                checkStatus(status);
                return takeAndFree(outBuf);
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
    }

    public static final class MasterKey extends ManagedHandle {
        private MasterKey(long handle) { super(handle); }

        public static MasterKey generate() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_MASTER_KEY_GEN.invokeExact(out));
                return new MasterKey(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public static MasterKey recover(String printableKit, byte[] wrapped) {
            try (Arena arena = Arena.ofConfined()) {
                byte[] kitBytes = printableKit.getBytes(StandardCharsets.UTF_8);
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                int status = (int) FN_RECOVERY_UNWRAP.invokeExact(
                    copyBytes(arena, kitBytes),
                    (long) kitBytes.length,
                    copyBytes(arena, wrapped),
                    (long) wrapped.length,
                    out
                );
                checkStatus(status);
                return new MasterKey(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public AppKey deriveAppKey(byte[] opusId, byte[] octaveId, String appId) {
            try (Arena arena = Arena.ofConfined()) {
                byte[] appBytes = appId.getBytes(StandardCharsets.UTF_8);
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                int status = (int) FN_DERIVE_APP_KEY.invokeExact(
                    raw(),
                    copyId16(arena, opusId),
                    copyId16(arena, octaveId),
                    copyBytes(arena, appBytes),
                    (long) appBytes.length,
                    out
                );
                checkStatus(status);
                return new AppKey(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public RecoveryBundle createRecoveryKit() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment kitBuf = arena.allocate(BUFFER_LAYOUT);
                MemorySegment wrapBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_RECOVERY_CREATE.invokeExact(raw(), kitBuf, wrapBuf));
                return new RecoveryBundle(
                    new String(takeAndFree(kitBuf), StandardCharsets.UTF_8),
                    takeAndFree(wrapBuf)
                );
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
    }

    public static final class PolicyEngine extends ManagedHandle {
        private PolicyEngine(long handle) { super(handle); }

        public static PolicyEngine create() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_KEYSIG_NEW.invokeExact(out));
                return new PolicyEngine(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public void assignUserRole(byte[] userId, String role) {
            try (Arena arena = Arena.ofConfined()) {
                byte[] rb = role.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_KEYSIG_ASSIGN_ROLE.invokeExact(
                    raw(), copyId16(arena, userId), copyBytes(arena, rb), (long) rb.length
                ));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public void revokeUserRole(byte[] userId, String role) {
            try (Arena arena = Arena.ofConfined()) {
                byte[] rb = role.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_KEYSIG_REVOKE_ROLE.invokeExact(
                    raw(), copyId16(arena, userId), copyBytes(arena, rb), (long) rb.length
                ));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public void addRolePolicy(
            String policyId, boolean allow, String role, String action, String resourceType, boolean requireSameOctave
        ) {
            try (Arena arena = Arena.ofConfined()) {
                byte[] pid = policyId.getBytes(StandardCharsets.UTF_8);
                byte[] rb = role.getBytes(StandardCharsets.UTF_8);
                byte[] ab = action.getBytes(StandardCharsets.UTF_8);
                byte[] rtb = resourceType.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_KEYSIG_ADD_POLICY.invokeExact(
                    raw(),
                    copyBytes(arena, pid), (long) pid.length,
                    allow ? (byte) 1 : (byte) 0,
                    copyBytes(arena, rb), (long) rb.length,
                    copyBytes(arena, ab), (long) ab.length,
                    copyBytes(arena, rtb), (long) rtb.length,
                    requireSameOctave ? (byte) 1 : (byte) 0
                ));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        public boolean evaluate(
            byte[] userId, byte[] opusId, byte[] principalOctave,
            String action, String resourceType, String resourceId, byte[] resourceOctave
        ) {
            try (Arena arena = Arena.ofConfined()) {
                byte[] ab = action.getBytes(StandardCharsets.UTF_8);
                byte[] rtb = resourceType.getBytes(StandardCharsets.UTF_8);
                byte[] ridb = resourceId.getBytes(StandardCharsets.UTF_8);
                MemorySegment out = arena.allocate(ValueLayout.JAVA_BYTE);
                checkStatus((int) FN_KEYSIG_EVALUATE.invokeExact(
                    raw(),
                    copyId16(arena, userId),
                    copyId16(arena, opusId),
                    copyId16(arena, principalOctave),
                    copyBytes(arena, ab), (long) ab.length,
                    copyBytes(arena, rtb), (long) rtb.length,
                    copyBytes(arena, ridb), (long) ridb.length,
                    copyId16(arena, resourceOctave),
                    out
                ));
                return out.get(ValueLayout.JAVA_BYTE, 0) != 0;
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
    }
}
