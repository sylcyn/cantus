package cantus;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Java 22+ / OpenJDK 25 Foreign Function & Memory (FFM) bindings for the unified Cantus native library.
 *
 * All cryptographic keys remain trapped inside Rust memory behind AutoCloseable opaque handles.
 *
 * <p><b>Releasing handles.</b> Call {@code close()} (or use try-with-resources) on every handle:
 * that is what releases the native object and wipes its key material at a known time. A
 * {@link Cleaner} also releases a handle whose owner became unreachable without being closed, but
 * only as a safety net; the garbage collector gives no guarantee about when that happens.
 *
 * <p><b>Threads.</b> Call this class from platform threads. When a native call fails, its error
 * text is read back from a thread-local slot in the native library by a second native call. A
 * virtual thread may be remounted on a different carrier thread between the two calls, and the
 * JDK offers no supported way to pin it there (a {@code synchronized} block no longer pins since
 * JDK 24). On a virtual thread the status code of a failure is still always correct, because it
 * is the first call's return value, but the message attached to the exception may be empty or
 * belong to another call.
 *
 * <p><b>Loading the native library.</b> The library is only ever loaded from an absolute path,
 * never by bare name, so the OS library search order (current directory, {@code PATH},
 * {@code LD_LIBRARY_PATH}, {@code java.library.path}) is never consulted. By default that path is
 * the platform library file in the class-path root directory (or next to the jar) this class
 * was loaded from.
 * The environment variable {@code CANTUS_NATIVE_LIB} is a development override: when set it must
 * be an absolute path to the library file, and a relative value is rejected, not resolved.
 * Anything able to set this variable for the process chooses the code that gets loaded, so do not
 * set it in production environments.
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

    // Fermata Stream (0x02) Hybrid PQ Continuous Ratchet
    private static final MethodHandle FN_STREAM_CREATE_PAIR = downcall(
        "cantus_stream_create_pair",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_STREAM_SEAL = downcall(
        "cantus_stream_seal",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_STREAM_OPEN = downcall(
        "cantus_stream_open",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS
        )
    );

    // Clef Zero-Knowledge Identity
    private static final MethodHandle FN_CLEF_NEW_MEMORY = downcall(
        "cantus_clef_new_memory",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_CLEF_OPEN_SQLITE_SEALED = downcall(
        "cantus_clef_open_sqlite_sealed",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_CLEF_REGISTER = downcall(
        "cantus_clef_register_user",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_CLEF_LOGIN = downcall(
        "cantus_clef_login_password",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_CLEF_VERIFY_TOKEN = downcall(
        "cantus_clef_verify_token",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );

    // Cadence Offline-First CRDT Sync Engine
    private static final MethodHandle FN_CADENCE_NEW_MEMORY = downcall(
        "cantus_cadence_new_memory",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_CADENCE_RELAY_NEW = downcall(
        "cantus_cadence_relay_new",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS)
    );
    private static final MethodHandle FN_CADENCE_SET_TEXT = downcall(
        "cantus_cadence_set_text_field",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG
        )
    );
    private static final MethodHandle FN_CADENCE_GET_TEXT = downcall(
        "cantus_cadence_get_text_field",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_CADENCE_INSERT_COLLAB = downcall(
        "cantus_cadence_insert_collab_text",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG
        )
    );
    private static final MethodHandle FN_CADENCE_SOFT_DELETE = downcall(
        "cantus_cadence_soft_delete",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG
        )
    );
    private static final MethodHandle FN_CADENCE_RESTORE = downcall(
        "cantus_cadence_restore",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG
        )
    );
    private static final MethodHandle FN_CADENCE_SHRED = downcall(
        "cantus_cadence_shred",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG
        )
    );
    private static final MethodHandle FN_CADENCE_STATUS = downcall(
        "cantus_cadence_record_status",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_CADENCE_SYNC = downcall(
        "cantus_cadence_sync_with_relay",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );

    // Live Encrypted TCP Echo & Mode 2 Local OS IPC
    private static final MethodHandle FN_ECHO_START = downcall(
        "cantus_echo_start_in_memory",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_ECHO_CONNECT = downcall(
        "cantus_echo_connect",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_ECHO_SERVER_VER = downcall(
        "cantus_echo_client_server_version",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_ECHO_ISSUE_INVITE = downcall(
        "cantus_echo_issue_registration_invite",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_ECHO_REGISTER = downcall(
        "cantus_echo_client_register_user_with_invite",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_ECHO_LOGIN = downcall(
        "cantus_echo_client_login_password",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_ECHO_AUTH = downcall(
        "cantus_echo_client_authenticate",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
        )
    );
    private static final MethodHandle FN_CADENCE_SYNC_ECHO = downcall(
        "cantus_cadence_sync_with_echo",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_IPC_SERVER_START = downcall(
        "cantus_ipc_server_start_unlocked",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_IPC_ISSUE_APP_DESC = downcall(
        "cantus_ipc_server_issue_app_descriptor",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_IPC_REVOKE_APP_TOKEN = downcall(
        "cantus_ipc_server_revoke_app_token",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_IPC_CLIENT_CONNECT = downcall(
        "cantus_ipc_client_connect",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_IPC_REQUEST_APP_KEY = downcall(
        "cantus_ipc_client_request_app_key",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS
        )
    );
    private static final MethodHandle FN_IPC_CLIENT_LOCK = downcall(
        "cantus_ipc_client_lock",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG)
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
            Path overridePath = Path.of(envPath);
            if (!overridePath.isAbsolute()) {
                throw new UnsatisfiedLinkError(
                    "CANTUS_NATIVE_LIB must be an absolute path to the cantus_ffi library; "
                        + "refusing relative value '" + envPath + "'"
                );
            }
            return SymbolLookup.libraryLookup(overridePath.normalize(), Arena.global());
        }
        // Load strictly from the code-source directory via an absolute path so the OS never
        // searches the current working directory (prevents DLL planting).
        try {
            Path codeLoc = Path.of(
                CantusNative.class.getProtectionDomain().getCodeSource().getLocation().toURI()
            ).toAbsolutePath().normalize();
            Path baseDir = java.nio.file.Files.isDirectory(codeLoc) ? codeLoc : codeLoc.getParent();
            if (baseDir != null) {
                Path candidate = baseDir.resolve(System.mapLibraryName("cantus_ffi")).toAbsolutePath().normalize();
                if (java.nio.file.Files.exists(candidate)) {
                    return SymbolLookup.libraryLookup(candidate, Arena.global());
                }
            }
        } catch (Exception ignored) {
            // Fall through to explicit error below.
        }
        throw new UnsatisfiedLinkError(
            "Unable to locate " + System.mapLibraryName("cantus_ffi")
                + " next to CantusNative; set CANTUS_NATIVE_LIB to an absolute path."
        );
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
        try (Arena arena = new WipingArena()) {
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

    /**
     * Confined arena that zero-fills every segment it allocated before releasing the memory, so
     * copies of passwords, plaintext, tokens and descriptors made for a native call do not linger
     * in freed native memory.
     */
    private static final class WipingArena implements Arena {
        private final Arena inner = Arena.ofConfined();
        private final ArrayList<MemorySegment> segments = new ArrayList<>();

        @Override
        public MemorySegment allocate(long byteSize, long byteAlignment) {
            MemorySegment seg = inner.allocate(byteSize, byteAlignment);
            segments.add(seg);
            return seg;
        }

        @Override
        public MemorySegment.Scope scope() {
            return inner.scope();
        }

        @Override
        public void close() {
            try {
                for (MemorySegment seg : segments) {
                    seg.fill((byte) 0);
                }
            } finally {
                inner.close();
            }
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

    /** Encodes an optional TOTP code for the native ABI, where a negative value means "none". */
    private static long totpArg(Integer totpCode) {
        if (totpCode == null) {
            return -1L;
        }
        if (totpCode < 0) {
            throw new IllegalArgumentException("TOTP code must not be negative");
        }
        return totpCode.longValue();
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
        try (Arena arena = new WipingArena()) {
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
        try (Arena arena = new WipingArena()) {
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
        private static final Cleaner CLEANER = Cleaner.create();

        /**
         * Frees the native handle exactly once. Holds only the handle value, never the owning
         * object, so registering it with the cleaner does not keep the owner reachable.
         */
        private static final class Release implements Runnable {
            private final AtomicLong handle;

            Release(long handle) {
                this.handle = new AtomicLong(handle);
            }

            @Override
            public void run() {
                long h = handle.getAndSet(0);
                if (h != 0) {
                    try {
                        int _ = (int) FN_HANDLE_FREE.invokeExact(h);
                    } catch (Throwable t) {
                        throw new RuntimeException(t);
                    }
                }
            }
        }

        private final Release release;
        private final Cleaner.Cleanable cleanable;

        protected ManagedHandle(long handle) {
            this.release = new Release(handle);
            this.cleanable = CLEANER.register(this, release);
        }

        protected long raw() {
            long h = release.handle.get();
            if (h == 0) {
                throw new CantusException(STATUS_INVALID_HANDLE, "handle already closed");
            }
            return h;
        }

        /**
         * Releases the native handle now. Safe to call more than once and from several threads:
         * the handle is freed exactly once. This is the primary way to release a handle; the
         * cleaner registered at construction only covers owners that were never closed.
         */
        @Override
        public void close() {
            cleanable.clean();
        }
    }

    public static final class AppKey extends ManagedHandle {
        private AppKey(long handle) { super(handle); }

        public byte[] seal(byte[] opusId, byte[] octaveId, byte[] recordId, long version, byte[] plaintext, byte padding) {
            try (Arena arena = new WipingArena()) {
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
            } finally {
                Reference.reachabilityFence(this);
            }
        }

        public byte[] open(byte[] opusId, byte[] octaveId, byte[] recordId, long version, byte[] envelope) {
            try (Arena arena = new WipingArena()) {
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
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    public static final class MasterKey extends ManagedHandle {
        private MasterKey(long handle) { super(handle); }

        public static MasterKey generate() {
            try (Arena arena = new WipingArena()) {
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
            byte[] kitBytes = printableKit.getBytes(StandardCharsets.UTF_8);
            try (Arena arena = new WipingArena()) {
                MemorySegment kitSeg = copyBytes(arena, kitBytes);
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                try {
                    int status = (int) FN_RECOVERY_UNWRAP.invokeExact(
                        kitSeg,
                        (long) kitBytes.length,
                        copyBytes(arena, wrapped),
                        (long) wrapped.length,
                        out
                    );
                    checkStatus(status);
                    return new MasterKey(out.get(ValueLayout.JAVA_LONG, 0));
                } finally {
                    if (!kitSeg.equals(MemorySegment.NULL)) {
                        kitSeg.fill((byte) 0);
                    }
                }
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            } finally {
                java.util.Arrays.fill(kitBytes, (byte) 0);
            }
        }

        public AppKey deriveAppKey(byte[] opusId, byte[] octaveId, String appId) {
            try (Arena arena = new WipingArena()) {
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
            } finally {
                Reference.reachabilityFence(this);
            }
        }

        public RecoveryBundle createRecoveryKit() {
            try (Arena arena = new WipingArena()) {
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
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    public static final class PolicyEngine extends ManagedHandle {
        private PolicyEngine(long handle) { super(handle); }

        public static PolicyEngine create() {
            try (Arena arena = new WipingArena()) {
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
            try (Arena arena = new WipingArena()) {
                byte[] rb = role.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_KEYSIG_ASSIGN_ROLE.invokeExact(
                    raw(), copyId16(arena, userId), copyBytes(arena, rb), (long) rb.length
                ));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            } finally {
                Reference.reachabilityFence(this);
            }
        }

        public void revokeUserRole(byte[] userId, String role) {
            try (Arena arena = new WipingArena()) {
                byte[] rb = role.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_KEYSIG_REVOKE_ROLE.invokeExact(
                    raw(), copyId16(arena, userId), copyBytes(arena, rb), (long) rb.length
                ));
            } catch (CantusException ex) {
                throw ex;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            } finally {
                Reference.reachabilityFence(this);
            }
        }

        public void addRolePolicy(
            String policyId, boolean allow, String role, String action, String resourceType, boolean requireSameOctave
        ) {
            try (Arena arena = new WipingArena()) {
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
            } finally {
                Reference.reachabilityFence(this);
            }
        }

        public boolean evaluate(
            byte[] userId, byte[] opusId, byte[] principalOctave,
            String action, String resourceType, String resourceId, byte[] resourceOctave
        ) {
            try (Arena arena = new WipingArena()) {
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
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    public static final byte[] DEFAULT_ID = new byte[] {
        0, 0, 0, 0, 0, 0, 0x40, 0, (byte) 0x80, 0, 0, 0, 0, 0, 0, 1
    };

    public record StreamPair(StreamSession leaf0, StreamSession leaf1) {}

    public static final class StreamSession extends ManagedHandle {
        private StreamSession(long handle) { super(handle); }

        public static StreamPair createPair(byte[] opusId, byte[] octaveId, byte[] groupId) {
            try (Arena arena = new WipingArena()) {
                MemorySegment h0 = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment h1 = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_STREAM_CREATE_PAIR.invokeExact(
                    copyId16(arena, opusId), copyId16(arena, octaveId), copyId16(arena, groupId), h0, h1
                ));
                return new StreamPair(
                    new StreamSession(h0.get(ValueLayout.JAVA_LONG, 0)),
                    new StreamSession(h1.get(ValueLayout.JAVA_LONG, 0))
                );
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
        }

        public byte[] seal(byte[] plaintext, byte padding) {
            try (Arena arena = new WipingArena()) {
                MemorySegment outBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_STREAM_SEAL.invokeExact(
                    raw(), copyBytes(arena, plaintext), (long) plaintext.length, padding, outBuf
                ));
                return takeAndFree(outBuf);
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }

        public byte[] open(byte[] envelope) {
            try (Arena arena = new WipingArena()) {
                MemorySegment outBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_STREAM_OPEN.invokeExact(
                    raw(), copyBytes(arena, envelope), (long) envelope.length, outBuf
                ));
                return takeAndFree(outBuf);
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }
    }

    public record RegisteredUser(byte[] userId, MasterKey masterKey, String recoveryKit) implements AutoCloseable {
        @Override public void close() { masterKey.close(); }
    }

    public record LoginSession(byte[] tokenBytes, MasterKey masterKey) implements AutoCloseable {
        @Override public void close() { masterKey.close(); }
    }

    public static final class ClefService extends ManagedHandle {
        private ClefService(long handle) { super(handle); }

        public static ClefService createInMemory(boolean fastTestKdf) {
            try (Arena arena = new WipingArena()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_CLEF_NEW_MEMORY.invokeExact(fastTestKdf ? (byte) 1 : (byte) 0, out));
                return new ClefService(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
        }

        /**
         * Opens a persistent SQLite-backed service whose sidecar key file ({@code dbPath + ".keys"},
         * holding the signing key, TOTP sealing key and OPAQUE setup) is sealed under
         * {@code passphrase}. A missing sidecar is created sealed; an existing one must unseal
         * with the same non-empty passphrase, otherwise a {@link CantusException} is thrown.
         */
        public static ClefService openSqliteSealed(String dbPath, String passphrase, boolean fastTestKdf) {
            byte[] db = dbPath.getBytes(StandardCharsets.UTF_8);
            byte[] pb = passphrase.getBytes(StandardCharsets.UTF_8);
            try (Arena arena = new WipingArena()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_CLEF_OPEN_SQLITE_SEALED.invokeExact(
                    copyBytes(arena, db), (long) db.length,
                    copyBytes(arena, pb), (long) pb.length,
                    fastTestKdf ? (byte) 1 : (byte) 0, out
                ));
                return new ClefService(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { java.util.Arrays.fill(pb, (byte) 0); }
        }

        public RegisteredUser registerUser(byte[] opusId, byte[] octaveId, String username, String password, long nowMs) {
            byte[] ub = username.getBytes(StandardCharsets.UTF_8);
            byte[] pb = password.getBytes(StandardCharsets.UTF_8);
            try (Arena arena = new WipingArena()) {
                MemorySegment pbSeg = copyBytes(arena, pb);
                MemorySegment uidOut = arena.allocate(16);
                MemorySegment mkOut = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment kitBuf = arena.allocate(BUFFER_LAYOUT);
                try {
                    checkStatus((int) FN_CLEF_REGISTER.invokeExact(
                        raw(), copyId16(arena, opusId), copyId16(arena, octaveId),
                        copyBytes(arena, ub), (long) ub.length,
                        pbSeg, (long) pb.length,
                        nowMs, uidOut, mkOut, kitBuf
                    ));
                    byte[] uid = uidOut.toArray(ValueLayout.JAVA_BYTE);
                    String kit = new String(takeAndFree(kitBuf), StandardCharsets.UTF_8);
                    return new RegisteredUser(uid, new MasterKey(mkOut.get(ValueLayout.JAVA_LONG, 0)), kit);
                } finally {
                    if (!pbSeg.equals(MemorySegment.NULL)) {
                        pbSeg.fill((byte) 0);
                    }
                }
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { java.util.Arrays.fill(pb, (byte) 0); Reference.reachabilityFence(this); }
        }

        public LoginSession loginPassword(byte[] opusId, String username, String password, long nowMs) {
            return loginPassword(opusId, username, password, nowMs, null);
        }

        /**
         * Password login for accounts with TOTP enabled: {@code totpCode} is the current code, or
         * {@code null} to send no code.
         */
        public LoginSession loginPassword(byte[] opusId, String username, String password, long nowMs, Integer totpCode) {
            long totpArg = totpArg(totpCode);
            byte[] ub = username.getBytes(StandardCharsets.UTF_8);
            byte[] pb = password.getBytes(StandardCharsets.UTF_8);
            try (Arena arena = new WipingArena()) {
                MemorySegment pbSeg = copyBytes(arena, pb);
                MemorySegment tokBuf = arena.allocate(BUFFER_LAYOUT);
                MemorySegment mkOut = arena.allocate(ValueLayout.JAVA_LONG);
                try {
                    checkStatus((int) FN_CLEF_LOGIN.invokeExact(
                        raw(), copyId16(arena, opusId),
                        copyBytes(arena, ub), (long) ub.length,
                        pbSeg, (long) pb.length,
                        totpArg, nowMs, tokBuf, mkOut
                    ));
                    return new LoginSession(takeAndFree(tokBuf), new MasterKey(mkOut.get(ValueLayout.JAVA_LONG, 0)));
                } finally {
                    if (!pbSeg.equals(MemorySegment.NULL)) {
                        pbSeg.fill((byte) 0);
                    }
                }
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { java.util.Arrays.fill(pb, (byte) 0); Reference.reachabilityFence(this); }
        }

        public byte[] verifyToken(byte[] tokenBytes, long nowMs) {
            try (Arena arena = new WipingArena()) {
                MemorySegment uidOut = arena.allocate(16);
                checkStatus((int) FN_CLEF_VERIFY_TOKEN.invokeExact(
                    raw(), copyBytes(arena, tokenBytes), (long) tokenBytes.length, nowMs, uidOut
                ));
                return uidOut.toArray(ValueLayout.JAVA_BYTE);
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }
    }

    public static final class BlindRelay extends ManagedHandle {
        private BlindRelay(long handle) { super(handle); }

        public static BlindRelay create() {
            try (Arena arena = new WipingArena()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_CADENCE_RELAY_NEW.invokeExact(out));
                return new BlindRelay(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
        }
    }

    public static final class CadenceEngine extends ManagedHandle {
        private CadenceEngine(long handle) { super(handle); }

        public static CadenceEngine createInMemory(byte[] opusId, byte[] octaveId, byte[] deviceId, long nowMs) {
            try (Arena arena = new WipingArena()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_CADENCE_NEW_MEMORY.invokeExact(
                    copyId16(arena, opusId), copyId16(arena, octaveId), copyId16(arena, deviceId), nowMs, out
                ));
                return new CadenceEngine(out.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
        }

        public void setTextField(AppKey ak, byte[] recId, String col, String field, String val, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] cb = col.getBytes(StandardCharsets.UTF_8);
                byte[] fb = field.getBytes(StandardCharsets.UTF_8);
                byte[] vb = val.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_CADENCE_SET_TEXT.invokeExact(
                    raw(), ak.raw(), copyId16(arena, recId),
                    copyBytes(arena, cb), (long) cb.length,
                    copyBytes(arena, fb), (long) fb.length,
                    copyBytes(arena, vb), (long) vb.length, nowMs
                ));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(ak); }
        }

        public String getTextField(AppKey ak, byte[] recId, String field) {
            try (Arena arena = new WipingArena()) {
                byte[] fb = field.getBytes(StandardCharsets.UTF_8);
                MemorySegment outBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_CADENCE_GET_TEXT.invokeExact(
                    raw(), ak.raw(), copyId16(arena, recId),
                    copyBytes(arena, fb), (long) fb.length, outBuf
                ));
                return new String(takeAndFree(outBuf), StandardCharsets.UTF_8);
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(ak); }
        }

        public void insertCollabText(AppKey ak, byte[] recId, String col, String field, long pos, String text, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] cb = col.getBytes(StandardCharsets.UTF_8);
                byte[] fb = field.getBytes(StandardCharsets.UTF_8);
                byte[] tb = text.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_CADENCE_INSERT_COLLAB.invokeExact(
                    raw(), ak.raw(), copyId16(arena, recId),
                    copyBytes(arena, cb), (long) cb.length,
                    copyBytes(arena, fb), (long) fb.length,
                    pos, copyBytes(arena, tb), (long) tb.length, nowMs
                ));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(ak); }
        }

        public void softDelete(AppKey ak, byte[] recId, String col, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] cb = col.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_CADENCE_SOFT_DELETE.invokeExact(
                    raw(), ak.raw(), copyId16(arena, recId), copyBytes(arena, cb), (long) cb.length, nowMs
                ));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(ak); }
        }

        public void restore(AppKey ak, byte[] recId, String col, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] cb = col.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_CADENCE_RESTORE.invokeExact(
                    raw(), ak.raw(), copyId16(arena, recId), copyBytes(arena, cb), (long) cb.length, nowMs
                ));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(ak); }
        }

        public void shred(AppKey ak, byte[] recId, String col, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] cb = col.getBytes(StandardCharsets.UTF_8);
                checkStatus((int) FN_CADENCE_SHRED.invokeExact(
                    raw(), ak.raw(), copyId16(arena, recId), copyBytes(arena, cb), (long) cb.length, nowMs
                ));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(ak); }
        }

        public int recordStatus(AppKey ak, byte[] recId) {
            try (Arena arena = new WipingArena()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_BYTE);
                checkStatus((int) FN_CADENCE_STATUS.invokeExact(raw(), ak.raw(), copyId16(arena, recId), out));
                return Byte.toUnsignedInt(out.get(ValueLayout.JAVA_BYTE, 0));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(ak); }
        }

        public void syncWith(BlindRelay relay, String cursor, AppKey ak, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] cb = cursor.getBytes(StandardCharsets.UTF_8);
                MemorySegment pushed = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment applied = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_CADENCE_SYNC.invokeExact(
                    raw(), relay.raw(), copyBytes(arena, cb), (long) cb.length, ak.raw(), nowMs, pushed, applied
                ));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(relay); Reference.reachabilityFence(ak); }
        }

        public long[] SyncWithEcho(EchoClient client, String cursor, AppKey ak, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] cb = cursor.getBytes(StandardCharsets.UTF_8);
                MemorySegment pushed = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment applied = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_CADENCE_SYNC_ECHO.invokeExact(
                    raw(), client.raw(), copyBytes(arena, cb), (long) cb.length, ak.raw(), nowMs, pushed, applied
                ));
                return new long[] { pushed.get(ValueLayout.JAVA_LONG, 0), applied.get(ValueLayout.JAVA_LONG, 0) };
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); Reference.reachabilityFence(client); Reference.reachabilityFence(ak); }
        }
    }

    public static final class EchoServer extends ManagedHandle {
        private final String localAddr;
        private final byte[] nodeVerifyingKey;

        private EchoServer(long handle, String localAddr, byte[] nodeVerifyingKey) {
            super(handle);
            this.localAddr = localAddr;
            this.nodeVerifyingKey = nodeVerifyingKey;
        }

        public static EchoServer startInMemory(String bindAddr) {
            try (Arena arena = new WipingArena()) {
                byte[] bb = bindAddr.getBytes(StandardCharsets.UTF_8);
                MemorySegment outH = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment addrBuf = arena.allocate(BUFFER_LAYOUT);
                MemorySegment vkOut = arena.allocate(32);
                checkStatus((int) FN_ECHO_START.invokeExact(
                    copyBytes(arena, bb), (long) bb.length, outH, addrBuf, vkOut
                ));
                String addr = new String(takeAndFree(addrBuf), StandardCharsets.UTF_8);
                return new EchoServer(outH.get(ValueLayout.JAVA_LONG, 0), addr, vkOut.toArray(ValueLayout.JAVA_BYTE));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
        }

        public String localAddr() { return localAddr; }
        public byte[] nodeVerifyingKey() { return nodeVerifyingKey.clone(); }

        /** Mints a single-use 32-byte invite for registering one user into the given Opus and Octave. */
        public byte[] issueRegistrationInvite(byte[] opusId, byte[] octaveId, long ttlMs) {
            try (Arena arena = new WipingArena()) {
                MemorySegment out = arena.allocate(32);
                checkStatus((int) FN_ECHO_ISSUE_INVITE.invokeExact(
                    raw(), copyId16(arena, opusId), copyId16(arena, octaveId), ttlMs, out
                ));
                return out.toArray(ValueLayout.JAVA_BYTE);
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }
    }

    public static final class EchoClient extends ManagedHandle {
        private EchoClient(long handle) { super(handle); }

        public static EchoClient connect(String addr, byte[] expectedNodeVk) {
            java.util.Objects.requireNonNull(expectedNodeVk, "expectedNodeVk is required for MITM key pinning");
            if (expectedNodeVk.length != 32) {
                throw new IllegalArgumentException("Expected verifying key must be 32 bytes");
            }
            try (Arena arena = new WipingArena()) {
                byte[] ab = addr.getBytes(StandardCharsets.UTF_8);
                MemorySegment vkSeg = copyBytes(arena, expectedNodeVk);
                MemorySegment outH = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_ECHO_CONNECT.invokeExact(
                    copyBytes(arena, ab), (long) ab.length, vkSeg, outH
                ));
                return new EchoClient(outH.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
        }

        public String serverVersion() {
            try (Arena arena = new WipingArena()) {
                MemorySegment outBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_ECHO_SERVER_VER.invokeExact(raw(), outBuf));
                return new String(takeAndFree(outBuf), StandardCharsets.UTF_8);
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }

        public RegisteredUser registerUser(byte[] opusId, byte[] octaveId, String username, String password, long nowMs) {
            return registerUser(opusId, octaveId, username, password, null, nowMs);
        }

        /**
         * Registers a user presenting a single-use 32-byte registration invite ({@code null} sends none).
         * An invite-only relay requires one, and it is the only way to join an existing Octave.
         */
        public RegisteredUser registerUser(byte[] opusId, byte[] octaveId, String username, String password, byte[] invite, long nowMs) {
            if (invite != null && invite.length != 32) {
                throw new IllegalArgumentException("Invite must be 32 bytes");
            }
            byte[] ub = username.getBytes(StandardCharsets.UTF_8);
            byte[] pb = password.getBytes(StandardCharsets.UTF_8);
            try (Arena arena = new WipingArena()) {
                MemorySegment pbSeg = copyBytes(arena, pb);
                MemorySegment inviteSeg = invite == null ? MemorySegment.NULL : copyBytes(arena, invite);
                MemorySegment uidOut = arena.allocate(16);
                MemorySegment mkOut = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment kitBuf = arena.allocate(BUFFER_LAYOUT);
                try {
                    checkStatus((int) FN_ECHO_REGISTER.invokeExact(
                        raw(), copyId16(arena, opusId), copyId16(arena, octaveId),
                        copyBytes(arena, ub), (long) ub.length,
                        pbSeg, (long) pb.length,
                        inviteSeg, nowMs, uidOut, mkOut, kitBuf
                    ));
                    return new RegisteredUser(
                        uidOut.toArray(ValueLayout.JAVA_BYTE),
                        new MasterKey(mkOut.get(ValueLayout.JAVA_LONG, 0)),
                        new String(takeAndFree(kitBuf), StandardCharsets.UTF_8)
                    );
                } finally {
                    if (!pbSeg.equals(MemorySegment.NULL)) {
                        pbSeg.fill((byte) 0);
                    }
                }
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { java.util.Arrays.fill(pb, (byte) 0); Reference.reachabilityFence(this); }
        }

        public LoginSession loginPassword(byte[] opusId, String username, String password) {
            return loginPassword(opusId, username, password, null);
        }

        /**
         * Password login for accounts with TOTP enabled: {@code totpCode} is the current code, or
         * {@code null} to send no code.
         */
        public LoginSession loginPassword(byte[] opusId, String username, String password, Integer totpCode) {
            long totpArg = totpArg(totpCode);
            byte[] ub = username.getBytes(StandardCharsets.UTF_8);
            byte[] pb = password.getBytes(StandardCharsets.UTF_8);
            try (Arena arena = new WipingArena()) {
                MemorySegment pbSeg = copyBytes(arena, pb);
                MemorySegment tokBuf = arena.allocate(BUFFER_LAYOUT);
                MemorySegment mkOut = arena.allocate(ValueLayout.JAVA_LONG);
                try {
                    checkStatus((int) FN_ECHO_LOGIN.invokeExact(
                        raw(), copyId16(arena, opusId),
                        copyBytes(arena, ub), (long) ub.length,
                        pbSeg, (long) pb.length,
                        totpArg, tokBuf, mkOut
                    ));
                    return new LoginSession(takeAndFree(tokBuf), new MasterKey(mkOut.get(ValueLayout.JAVA_LONG, 0)));
                } finally {
                    if (!pbSeg.equals(MemorySegment.NULL)) {
                        pbSeg.fill((byte) 0);
                    }
                }
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { java.util.Arrays.fill(pb, (byte) 0); Reference.reachabilityFence(this); }
        }

        public void authenticate(byte[] tokenBytes) {
            try (Arena arena = new WipingArena()) {
                checkStatus((int) FN_ECHO_AUTH.invokeExact(
                    raw(), copyBytes(arena, tokenBytes), (long) tokenBytes.length
                ));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }
    }

    public record AppSessionGrant(AppKey appKey, byte[] tokenBytes) implements AutoCloseable {
        @Override public void close() { appKey.close(); }
    }

    public static final class LocalIpcServer extends ManagedHandle {
        private byte[] controllerDescriptor;

        private LocalIpcServer(long handle, byte[] descriptorBytes) {
            super(handle);
            this.controllerDescriptor = descriptorBytes;
        }

        public static LocalIpcServer startUnlocked(
            MasterKey masterKey, byte[] opusId, byte[] octaveId, byte[] userId, long nowMs, long ttlMs
        ) {
            try (Arena arena = new WipingArena()) {
                MemorySegment outH = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment descBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_IPC_SERVER_START.invokeExact(
                    masterKey.raw(),
                    copyId16(arena, opusId), copyId16(arena, octaveId), copyId16(arena, userId),
                    nowMs, ttlMs, outH, descBuf
                ));
                return new LocalIpcServer(outH.get(ValueLayout.JAVA_LONG, 0), takeAndFree(descBuf));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(masterKey); }
        }

        public byte[] takeControllerDescriptor() {
            if (controllerDescriptor == null) {
                throw new IllegalStateException("Controller descriptor has already been taken or server is closed");
            }
            byte[] copy = controllerDescriptor.clone();
            java.util.Arrays.fill(controllerDescriptor, (byte) 0);
            controllerDescriptor = null;
            return copy;
        }

        public byte[] issueAppDescriptor(String appId) {
            try (Arena arena = new WipingArena()) {
                byte[] ab = appId.getBytes(StandardCharsets.UTF_8);
                MemorySegment descBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_IPC_ISSUE_APP_DESC.invokeExact(
                    raw(), copyBytes(arena, ab), (long) ab.length, descBuf
                ));
                return takeAndFree(descBuf);
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }

        public boolean revokeAppToken(String appId) {
            try (Arena arena = new WipingArena()) {
                byte[] ab = appId.getBytes(StandardCharsets.UTF_8);
                MemorySegment outRevoked = arena.allocate(ValueLayout.JAVA_BYTE);
                checkStatus((int) FN_IPC_REVOKE_APP_TOKEN.invokeExact(
                    raw(), copyBytes(arena, ab), (long) ab.length, outRevoked
                ));
                return outRevoked.get(ValueLayout.JAVA_BYTE, 0) != 0;
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }

        @Override
        public void close() {
            if (controllerDescriptor != null) {
                java.util.Arrays.fill(controllerDescriptor, (byte) 0);
                controllerDescriptor = null;
            }
            super.close();
        }
    }

    public static final class LocalIpcClient extends ManagedHandle {
        private LocalIpcClient(long handle) { super(handle); }

        public static LocalIpcClient connect(byte[] descriptorBytes) {
            try (Arena arena = new WipingArena()) {
                MemorySegment outH = arena.allocate(ValueLayout.JAVA_LONG);
                checkStatus((int) FN_IPC_CLIENT_CONNECT.invokeExact(
                    copyBytes(arena, descriptorBytes), (long) descriptorBytes.length, outH
                ));
                return new LocalIpcClient(outH.get(ValueLayout.JAVA_LONG, 0));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
        }

        public AppSessionGrant requestAppKey(String appId, long nowMs) {
            try (Arena arena = new WipingArena()) {
                byte[] ab = appId.getBytes(StandardCharsets.UTF_8);
                MemorySegment akOut = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment tokBuf = arena.allocate(BUFFER_LAYOUT);
                checkStatus((int) FN_IPC_REQUEST_APP_KEY.invokeExact(
                    raw(), copyBytes(arena, ab), (long) ab.length, nowMs, akOut, tokBuf
                ));
                return new AppSessionGrant(new AppKey(akOut.get(ValueLayout.JAVA_LONG, 0)), takeAndFree(tokBuf));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }

        public void lock() {
            try {
                checkStatus((int) FN_IPC_CLIENT_LOCK.invokeExact(raw()));
            } catch (CantusException ex) { throw ex; } catch (Throwable t) { throw new RuntimeException(t); }
            finally { Reference.reachabilityFence(this); }
        }
    }
}
