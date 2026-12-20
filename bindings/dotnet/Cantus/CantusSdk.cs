using System.Security.Cryptography;
using System.Text;

namespace Cantus.Core
{
    /// <summary>Diagnostics and ABI compatibility checks for the compiled Cantus native core.</summary>
    public static class CantusRuntime
    {
        public static uint AbiVersion => NativeMethods.cantus_abi_version();

        public static void EnsureAbiCompatible() => NativeMethods.EnsureAbiCompatible();

        public static string FourPartVersion()
        {
            NativeMethods.EnsureAbiCompatible();
            CantusBuffer buf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_version_four_part(ref buf));
            return Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref buf));
        }

        public static string VersionInfoString()
        {
            NativeMethods.EnsureAbiCompatible();
            CantusBuffer buf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_version_info_string(ref buf));
            return Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref buf));
        }
    }
}

namespace Cantus.Fermata
{
    /// <summary>Result of creating a checksummed Personal Recovery Kit wrapping a UserMasterKey.</summary>
    public sealed record RecoveryBundle(string PrintableKit, byte[] WrappedMasterKey);

    /// <summary>Zero-knowledge E2EE Vault operations backed by Rust opaque key handles.</summary>
    public static class Vault
    {
        public static MasterKeyHandle GenerateMasterKey()
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_master_key_generate(out ulong handle));
            return new MasterKeyHandle(handle);
        }

        public static AppKeyHandle DeriveAppKey(
            MasterKeyHandle masterKey,
            byte[] opusId16,
            byte[] octaveId16,
            string appId)
        {
            ValidateId16(opusId16, nameof(opusId16));
            ValidateId16(octaveId16, nameof(octaveId16));
            byte[] appBytes = Encoding.UTF8.GetBytes(appId);
            NativeMethods.CheckStatus(NativeMethods.cantus_master_key_derive_app_key(
                masterKey.RawId,
                opusId16,
                octaveId16,
                appBytes,
                (nuint)appBytes.Length,
                out ulong appHandle));
            return new AppKeyHandle(appHandle);
        }

        public static byte[] SealForApp(
            AppKeyHandle appKey,
            byte[] opusId16,
            byte[] octaveId16,
            byte[] recordId16,
            ulong version,
            byte[] plaintext,
            PaddingProfile padding = PaddingProfile.Bucket4K)
        {
            ValidateId16(opusId16, nameof(opusId16));
            ValidateId16(octaveId16, nameof(octaveId16));
            ValidateId16(recordId16, nameof(recordId16));
            CantusBuffer outEnv = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_vault_seal_for_app(
                appKey.RawId,
                opusId16,
                octaveId16,
                recordId16,
                version,
                plaintext,
                (nuint)plaintext.Length,
                (byte)padding,
                ref outEnv));
            return NativeMethods.TakeAndFree(ref outEnv);
        }

        public static byte[] OpenForApp(
            AppKeyHandle appKey,
            byte[] opusId16,
            byte[] octaveId16,
            byte[] recordId16,
            ulong version,
            byte[] envelope)
        {
            ValidateId16(opusId16, nameof(opusId16));
            ValidateId16(octaveId16, nameof(octaveId16));
            ValidateId16(recordId16, nameof(recordId16));
            CantusBuffer outPt = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_vault_open_for_app(
                appKey.RawId,
                opusId16,
                octaveId16,
                recordId16,
                version,
                envelope,
                (nuint)envelope.Length,
                ref outPt));
            return NativeMethods.TakeAndFree(ref outPt);
        }

        public static RecoveryBundle CreateRecoveryKit(MasterKeyHandle masterKey)
        {
            CantusBuffer printableBuf = default;
            CantusBuffer wrappedBuf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_recovery_kit_create_and_wrap(
                masterKey.RawId,
                ref printableBuf,
                ref wrappedBuf));
            string printable = Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref printableBuf));
            byte[] wrapped = NativeMethods.TakeAndFree(ref wrappedBuf);
            return new RecoveryBundle(printable, wrapped);
        }

        public static MasterKeyHandle RecoverMasterKey(string printableKit, byte[] wrappedMasterKey)
        {
            byte[] kitBytes = NativeMethods.SecretUtf8(printableKit);
            try
            {
                NativeMethods.CheckStatus(NativeMethods.cantus_recovery_kit_unwrap(
                    kitBytes,
                    (nuint)kitBytes.Length,
                    wrappedMasterKey,
                    (nuint)wrappedMasterKey.Length,
                    out ulong handle));
                return new MasterKeyHandle(handle);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kitBytes);
            }
        }

        private static void ValidateId16(byte[] id, string paramName)
        {
            if (id.Length != 16)
            {
                throw new ArgumentException("Identifier must be exactly 16 bytes.", paramName);
            }
        }
    }
}

namespace Cantus.Keysig
{
    /// <summary>Offline dynamic RBAC/ABAC policy engine backed by Rust opaque handles.</summary>
    public sealed class PolicyEvaluator : IDisposable
    {
        private readonly PolicyEngineHandle _handle;

        public PolicyEvaluator()
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_new(out ulong handle));
            _handle = new PolicyEngineHandle(handle);
        }

        public void AssignUserRole(byte[] userId16, string role)
        {
            byte[] roleBytes = Encoding.UTF8.GetBytes(role);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_assign_user_role(
                _handle.RawId,
                userId16,
                roleBytes,
                (nuint)roleBytes.Length));
        }

        public void RevokeUserRole(byte[] userId16, string role)
        {
            byte[] roleBytes = Encoding.UTF8.GetBytes(role);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_revoke_user_role(
                _handle.RawId,
                userId16,
                roleBytes,
                (nuint)roleBytes.Length));
        }

        public void AddRolePolicy(
            string policyId,
            bool allow,
            string role,
            string action,
            string resourceType,
            bool requireSameOctave = true)
        {
            byte[] pid = Encoding.UTF8.GetBytes(policyId);
            byte[] roleBytes = Encoding.UTF8.GetBytes(role);
            byte[] actBytes = Encoding.UTF8.GetBytes(action);
            byte[] resBytes = Encoding.UTF8.GetBytes(resourceType);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_add_role_policy(
                _handle.RawId,
                pid, (nuint)pid.Length,
                allow ? (byte)1 : (byte)0,
                roleBytes, (nuint)roleBytes.Length,
                actBytes, (nuint)actBytes.Length,
                resBytes, (nuint)resBytes.Length,
                requireSameOctave ? (byte)1 : (byte)0));
        }

        public bool Evaluate(
            byte[] userId16,
            byte[] opusId16,
            byte[] principalOctave16,
            string action,
            string resourceType,
            string resourceId,
            byte[] resourceOctave16)
        {
            byte[] act = Encoding.UTF8.GetBytes(action);
            byte[] rType = Encoding.UTF8.GetBytes(resourceType);
            byte[] rId = Encoding.UTF8.GetBytes(resourceId);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_evaluate(
                _handle.RawId,
                userId16,
                opusId16,
                principalOctave16,
                act, (nuint)act.Length,
                rType, (nuint)rType.Length,
                rId, (nuint)rId.Length,
                resourceOctave16,
                out byte allowed));
            return allowed != 0;
        }

        public void Dispose() => _handle.Dispose();
    }
}

namespace Cantus.Fermata
{
    /// <summary>Continuous forward-secret Hybrid PQ Stream (0x02) ratcheting session.</summary>
    public sealed class StreamSession : IDisposable
    {
        private readonly StreamSessionHandle _handle;

        private StreamSession(ulong raw) => _handle = new StreamSessionHandle(raw);

        public static (StreamSession Leaf0, StreamSession Leaf1) CreatePair(
            byte[] opusId16,
            byte[] octaveId16,
            byte[] groupId16)
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_stream_create_pair(
                opusId16, octaveId16, groupId16, out ulong h0, out ulong h1));
            return (new StreamSession(h0), new StreamSession(h1));
        }

        public byte[] Seal(byte[] plaintext, PaddingProfile padding = PaddingProfile.Bucket256)
        {
            CantusBuffer outEnv = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_stream_seal(
                _handle.RawId, plaintext, (nuint)plaintext.Length, (byte)padding, ref outEnv));
            return NativeMethods.TakeAndFree(ref outEnv);
        }

        public byte[] Open(byte[] envelope)
        {
            CantusBuffer outPt = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_stream_open(
                _handle.RawId, envelope, (nuint)envelope.Length, ref outPt));
            return NativeMethods.TakeAndFree(ref outPt);
        }

        public void Dispose() => _handle.Dispose();
    }
}

namespace Cantus.Clef
{
    public sealed record RegisteredAccount(byte[] UserId, MasterKeyHandle MasterKey, string RecoveryKit) : IDisposable
    {
        public void Dispose() => MasterKey.Dispose();
    }

    public sealed record LoginResult(byte[] IdentityTokenBytes, MasterKeyHandle MasterKey) : IDisposable
    {
        public void Dispose() => MasterKey.Dispose();
    }

    /// <summary>Zero-knowledge Clef identity service backed by Rust Memory or SQLite stores.</summary>
    public sealed class ClefClient : IDisposable
    {
        public static readonly byte[] DefaultId = [0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1];
        private readonly ClefHandle _handle;

        private ClefClient(ulong raw) => _handle = new ClefHandle(raw);

        public static ClefClient CreateInMemory(bool fastTestKdf = false)
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_clef_new_memory(
                fastTestKdf ? (byte)1 : (byte)0, out ulong h));
            return new ClefClient(h);
        }

        /// <summary>
        /// Opens a persistent SQLite-backed service. Its signing key, TOTP sealing key and OPAQUE
        /// setup are kept in the sidecar file <c>&lt;dbPath&gt;.keys</c> in plaintext, protected
        /// only by owner-only file permissions. Prefer <see cref="OpenSqliteSealed"/>.
        /// </summary>
        public static ClefClient OpenSqlite(string dbPath, bool fastTestKdf = false)
        {
            NativeMethods.EnsureAbiCompatible();
            byte[] pathBytes = Encoding.UTF8.GetBytes(dbPath);
            NativeMethods.CheckStatus(NativeMethods.cantus_clef_open_sqlite(
                pathBytes, (nuint)pathBytes.Length, fastTestKdf ? (byte)1 : (byte)0, out ulong h));
            return new ClefClient(h);
        }

        /// <summary>
        /// Opens a persistent SQLite-backed service whose sidecar key file
        /// (<c>&lt;dbPath&gt;.keys</c>) is sealed under <paramref name="passphrase"/>. A missing
        /// sidecar is created sealed; an existing one must unseal with the same non-empty
        /// passphrase, otherwise the call throws.
        /// </summary>
        public static ClefClient OpenSqliteSealed(string dbPath, string passphrase, bool fastTestKdf = false)
        {
            NativeMethods.EnsureAbiCompatible();
            byte[] pathBytes = Encoding.UTF8.GetBytes(dbPath);
            byte[] passBytes = NativeMethods.SecretUtf8(passphrase);
            try
            {
                NativeMethods.CheckStatus(NativeMethods.cantus_clef_open_sqlite_sealed(
                    pathBytes, (nuint)pathBytes.Length, passBytes, (nuint)passBytes.Length,
                    fastTestKdf ? (byte)1 : (byte)0, out ulong h));
                return new ClefClient(h);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passBytes);
            }
        }

        public RegisteredAccount RegisterUser(
            byte[] opusId16,
            byte[] octaveId16,
            string username,
            string password,
            ulong nowMs)
        {
            byte[] uBytes = Encoding.UTF8.GetBytes(username);
            byte[] pBytes = NativeMethods.SecretUtf8(password);
            try
            {
                byte[] userId = new byte[16];
                CantusBuffer kitBuf = default;
                NativeMethods.CheckStatus(NativeMethods.cantus_clef_register_user(
                    _handle.RawId, opusId16, octaveId16, uBytes, (nuint)uBytes.Length,
                    pBytes, (nuint)pBytes.Length, nowMs, userId, out ulong mkHandle, ref kitBuf));
                string kit = Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref kitBuf));
                return new RegisteredAccount(userId, new MasterKeyHandle(mkHandle), kit);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pBytes);
            }
        }

        /// <summary>Offloads Argon2id user registration to the .NET thread pool to keep UI/request threads responsive.</summary>
        public Task<RegisteredAccount> RegisterUserAsync(
            byte[] opusId16,
            byte[] octaveId16,
            string username,
            string password,
            ulong nowMs,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => RegisterUser(opusId16, octaveId16, username, password, nowMs), cancellationToken);

        public LoginResult LoginPassword(
            byte[] opusId16,
            string username,
            string password,
            ulong nowMs,
            uint? totpCode = null)
        {
            byte[] uBytes = Encoding.UTF8.GetBytes(username);
            byte[] pBytes = NativeMethods.SecretUtf8(password);
            try
            {
                CantusBuffer tokBuf = default;
                long totpArg = totpCode.HasValue ? totpCode.Value : -1;
                NativeMethods.CheckStatus(NativeMethods.cantus_clef_login_password(
                    _handle.RawId, opusId16, uBytes, (nuint)uBytes.Length,
                    pBytes, (nuint)pBytes.Length, totpArg, nowMs, ref tokBuf, out ulong mkHandle));
                byte[] tok = NativeMethods.TakeAndFree(ref tokBuf);
                return new LoginResult(tok, new MasterKeyHandle(mkHandle));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pBytes);
            }
        }

        /// <summary>Offloads Argon2id password login to the .NET thread pool to keep UI/request threads responsive.</summary>
        public Task<LoginResult> LoginPasswordAsync(
            byte[] opusId16,
            string username,
            string password,
            ulong nowMs,
            uint? totpCode = null,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => LoginPassword(opusId16, username, password, nowMs, totpCode), cancellationToken);

        public byte[] VerifyToken(byte[] tokenBytes, ulong nowMs)
        {
            byte[] userId = new byte[16];
            NativeMethods.CheckStatus(NativeMethods.cantus_clef_verify_token(
                _handle.RawId, tokenBytes, (nuint)tokenBytes.Length, nowMs, userId));
            return userId;
        }

        public void Dispose() => _handle.Dispose();
    }
}

namespace Cantus.Cadence
{
    public enum RecordLifecycleStatus : byte
    {
        Missing = 0,
        Active = 1,
        Trashed = 2,
        Shredded = 3,
    }

    public sealed record SyncStats(ulong PushedOps, ulong AppliedRemoteOps);

    /// <summary>Blind relay hub for zero-knowledge multi-engine Cadence sync.</summary>
    public sealed class BlindRelay : IDisposable
    {
        internal readonly BlindRelayHandle Handle;

        public BlindRelay()
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_relay_new(out ulong h));
            Handle = new BlindRelayHandle(h);
        }

        public void Dispose() => Handle.Dispose();
    }

    /// <summary>Offline-first CRDT field &amp; collaborative text engine backed by Rust.</summary>
    public sealed class CadenceClient : IDisposable
    {
        private readonly CadenceHandle _handle;

        private CadenceClient(ulong raw) => _handle = new CadenceHandle(raw);

        public static CadenceClient CreateInMemory(
            byte[] opusId16,
            byte[] octaveId16,
            byte[] deviceId16,
            ulong nowMs)
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_new_memory(
                opusId16, octaveId16, deviceId16, nowMs, out ulong h));
            return new CadenceClient(h);
        }

        public void SetTextField(
            AppKeyHandle appKey,
            byte[] recordId16,
            string collection,
            string field,
            string value,
            ulong nowMs)
        {
            byte[] col = Encoding.UTF8.GetBytes(collection);
            byte[] fld = Encoding.UTF8.GetBytes(field);
            byte[] val = Encoding.UTF8.GetBytes(value);
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_set_text_field(
                _handle.RawId, appKey.RawId, recordId16, col, (nuint)col.Length,
                fld, (nuint)fld.Length, val, (nuint)val.Length, nowMs));
        }

        public string GetTextField(AppKeyHandle appKey, byte[] recordId16, string field)
        {
            byte[] fld = Encoding.UTF8.GetBytes(field);
            CantusBuffer outBuf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_get_text_field(
                _handle.RawId, appKey.RawId, recordId16, fld, (nuint)fld.Length, ref outBuf));
            return Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref outBuf));
        }

        public void InsertCollabText(
            AppKeyHandle appKey,
            byte[] recordId16,
            string collection,
            string field,
            int visiblePos,
            string text,
            ulong nowMs)
        {
            byte[] col = Encoding.UTF8.GetBytes(collection);
            byte[] fld = Encoding.UTF8.GetBytes(field);
            byte[] txt = Encoding.UTF8.GetBytes(text);
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_insert_collab_text(
                _handle.RawId, appKey.RawId, recordId16, col, (nuint)col.Length,
                fld, (nuint)fld.Length, (nuint)visiblePos, txt, (nuint)txt.Length, nowMs));
        }

        public void SoftDelete(AppKeyHandle appKey, byte[] recordId16, string collection, ulong nowMs)
        {
            byte[] col = Encoding.UTF8.GetBytes(collection);
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_soft_delete(
                _handle.RawId, appKey.RawId, recordId16, col, (nuint)col.Length, nowMs));
        }

        public void Restore(AppKeyHandle appKey, byte[] recordId16, string collection, ulong nowMs)
        {
            byte[] col = Encoding.UTF8.GetBytes(collection);
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_restore(
                _handle.RawId, appKey.RawId, recordId16, col, (nuint)col.Length, nowMs));
        }

        public void Shred(AppKeyHandle appKey, byte[] recordId16, string collection, ulong nowMs)
        {
            byte[] col = Encoding.UTF8.GetBytes(collection);
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_shred(
                _handle.RawId, appKey.RawId, recordId16, col, (nuint)col.Length, nowMs));
        }

        public RecordLifecycleStatus GetRecordStatus(AppKeyHandle appKey, byte[] recordId16)
        {
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_record_status(
                _handle.RawId, appKey.RawId, recordId16, out byte code));
            return (RecordLifecycleStatus)code;
        }

        public SyncStats SyncWith(BlindRelay relay, string cursorKey, AppKeyHandle appKey, ulong nowMs)
        {
            byte[] cur = Encoding.UTF8.GetBytes(cursorKey);
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_sync_with_relay(
                _handle.RawId, relay.Handle.RawId, cur, (nuint)cur.Length,
                appKey.RawId, nowMs, out ulong pushed, out ulong applied));
            return new SyncStats(pushed, applied);
        }

        /// <summary>Runs encrypted CRDT relay sync asynchronously off the calling thread.</summary>
        public Task<SyncStats> SyncWithAsync(
            BlindRelay relay,
            string cursorKey,
            AppKeyHandle appKey,
            ulong nowMs,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => SyncWith(relay, cursorKey, appKey, nowMs), cancellationToken);

        public SyncStats SyncWith(Cantus.Echo.EchoClient EchoClient, string cursorKey, AppKeyHandle appKey, ulong nowMs)
        {
            byte[] cur = Encoding.UTF8.GetBytes(cursorKey);
            NativeMethods.CheckStatus(NativeMethods.cantus_cadence_sync_with_echo(
                _handle.RawId, EchoClient.Handle.RawId, cur, (nuint)cur.Length,
                appKey.RawId, nowMs, out ulong pushed, out ulong applied));
            return new SyncStats(pushed, applied);
        }

        /// <summary>Runs encrypted TCP Echo CRDT sync asynchronously off the calling thread.</summary>
        public Task<SyncStats> SyncWithAsync(
            Cantus.Echo.EchoClient EchoClient,
            string cursorKey,
            AppKeyHandle appKey,
            ulong nowMs,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => SyncWith(EchoClient, cursorKey, appKey, nowMs), cancellationToken);

        public void Dispose() => _handle.Dispose();
    }
}

namespace Cantus.Echo
{
    /// <summary>Live encrypted TCP Cantus Echo server (Fermata Noise transport).</summary>
    public sealed class EchoServer : IDisposable
    {
        private readonly EchoServerHandle _handle;

        public string LocalAddr { get; }
        public byte[] NodeVerifyingKey { get; }

        private EchoServer(ulong raw, string localAddr, byte[] nodeVerifyingKey)
        {
            _handle = new EchoServerHandle(raw);
            LocalAddr = localAddr;
            NodeVerifyingKey = nodeVerifyingKey;
        }

        public static EchoServer StartInMemory(string bindAddr = "127.0.0.1:0")
        {
            NativeMethods.EnsureAbiCompatible();
            byte[] bindBytes = Encoding.UTF8.GetBytes(bindAddr);
            CantusBuffer addrBuf = default;
            byte[] vk = new byte[32];
            NativeMethods.CheckStatus(NativeMethods.cantus_echo_start_in_memory(
                bindBytes, (nuint)bindBytes.Length, out ulong h, ref addrBuf, vk));
            string actualAddr = Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref addrBuf));
            return new EchoServer(h, actualAddr, vk);
        }

        /// <summary>Mints a single-use 32-byte invite for registering one user into the given Opus and Octave.</summary>
        public byte[] IssueRegistrationInvite(byte[] opusId16, byte[] octaveId16, ulong ttlMs)
        {
            byte[] invite = new byte[32];
            NativeMethods.CheckStatus(NativeMethods.cantus_echo_issue_registration_invite(
                _handle.RawId, opusId16, octaveId16, ttlMs, invite));
            return invite;
        }

        public void Dispose() => _handle.Dispose();
    }

    /// <summary>Live encrypted TCP client connected to a Cantus EchoServer.</summary>
    public sealed class EchoClient : IDisposable
    {
        internal readonly EchoClientHandle Handle;

        private EchoClient(ulong raw) => Handle = new EchoClientHandle(raw);

        public static EchoClient Connect(string addr, byte[] expectedNodeVerifyingKey)
        {
            NativeMethods.EnsureAbiCompatible();
            ArgumentNullException.ThrowIfNull(expectedNodeVerifyingKey);
            if (expectedNodeVerifyingKey.Length != 32)
            {
                throw new ArgumentException("Verifying key must be exactly 32 bytes.", nameof(expectedNodeVerifyingKey));
            }
            byte[] addrBytes = Encoding.UTF8.GetBytes(addr);
            NativeMethods.CheckStatus(NativeMethods.cantus_echo_connect(
                addrBytes, (nuint)addrBytes.Length, expectedNodeVerifyingKey, out ulong h));
            return new EchoClient(h);
        }

        /// <summary>Connects and completes the mutually authenticated Fermata TCP handshake off the calling thread.</summary>
        public static Task<EchoClient> ConnectAsync(
            string addr,
            byte[] expectedNodeVerifyingKey,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => Connect(addr, expectedNodeVerifyingKey), cancellationToken);

        public string ServerVersion()
        {
            CantusBuffer outBuf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_echo_client_server_version(Handle.RawId, ref outBuf));
            return Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref outBuf));
        }

        /// <summary>Fetches the Echo relay's 4-part version asynchronously off the calling thread.</summary>
        public Task<string> ServerVersionAsync(CancellationToken cancellationToken = default) =>
            Task.Run(ServerVersion, cancellationToken);

        /// <summary>
        /// Registers a user. <paramref name="invite"/> is the single-use 32-byte token an invite-only relay
        /// requires, and the only way to join an Octave that already exists.
        /// </summary>
        public Cantus.Clef.RegisteredAccount RegisterUser(
            byte[] opusId16,
            byte[] octaveId16,
            string username,
            string password,
            ulong nowMs,
            byte[]? invite = null)
        {
            if (invite is not null && invite.Length != 32)
            {
                throw new ArgumentException("Invite must be exactly 32 bytes.", nameof(invite));
            }
            byte[] uBytes = Encoding.UTF8.GetBytes(username);
            byte[] pBytes = NativeMethods.SecretUtf8(password);
            try
            {
                byte[] userId = new byte[16];
                CantusBuffer kitBuf = default;
                NativeMethods.CheckStatus(NativeMethods.cantus_echo_client_register_user_with_invite(
                    Handle.RawId, opusId16, octaveId16, uBytes, (nuint)uBytes.Length,
                    pBytes, (nuint)pBytes.Length, invite, nowMs, userId, out ulong mkHandle, ref kitBuf));
                string kit = Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref kitBuf));
                return new Cantus.Clef.RegisteredAccount(userId, new MasterKeyHandle(mkHandle), kit);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pBytes);
            }
        }

        public Task<Cantus.Clef.RegisteredAccount> RegisterUserAsync(
            byte[] opusId16,
            byte[] octaveId16,
            string username,
            string password,
            ulong nowMs,
            CancellationToken cancellationToken = default,
            byte[]? invite = null) =>
            Task.Run(() => RegisterUser(opusId16, octaveId16, username, password, nowMs, invite), cancellationToken);

        public Cantus.Clef.LoginResult LoginPassword(
            byte[] opusId16,
            string username,
            string password,
            uint? totpCode = null)
        {
            byte[] uBytes = Encoding.UTF8.GetBytes(username);
            byte[] pBytes = NativeMethods.SecretUtf8(password);
            try
            {
                CantusBuffer tokBuf = default;
                long totpArg = totpCode.HasValue ? totpCode.Value : -1;
                NativeMethods.CheckStatus(NativeMethods.cantus_echo_client_login_password(
                    Handle.RawId, opusId16, uBytes, (nuint)uBytes.Length,
                    pBytes, (nuint)pBytes.Length, totpArg, ref tokBuf, out ulong mkHandle));
                return new Cantus.Clef.LoginResult(NativeMethods.TakeAndFree(ref tokBuf), new MasterKeyHandle(mkHandle));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pBytes);
            }
        }

        public Task<Cantus.Clef.LoginResult> LoginPasswordAsync(
            byte[] opusId16,
            string username,
            string password,
            uint? totpCode = null,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => LoginPassword(opusId16, username, password, totpCode), cancellationToken);

        public void Authenticate(byte[] identityTokenBytes)
        {
            NativeMethods.CheckStatus(NativeMethods.cantus_echo_client_authenticate(
                Handle.RawId, identityTokenBytes, (nuint)identityTokenBytes.Length));
        }

        public Task AuthenticateAsync(byte[] identityTokenBytes, CancellationToken cancellationToken = default) =>
            Task.Run(() => Authenticate(identityTokenBytes), cancellationToken);

        public void Dispose() => Handle.Dispose();
    }
}

namespace Cantus.Clef
{
    public sealed record AppSessionGrant(AppKeyHandle AppKey, byte[] TokenBytes) : IDisposable
    {
        public void Dispose() => AppKey.Dispose();
    }

    /// <summary>Mode 2 cross-process local OS IPC vault daemon holding an unlocked UserMasterKey.</summary>
    public sealed class LocalIpcServer : IDisposable
    {
        private readonly LocalIpcServerHandle _handle;
        private byte[]? _controllerDescriptor;

        private LocalIpcServer(ulong raw, byte[] descriptorBytes)
        {
            _handle = new LocalIpcServerHandle(raw);
            _controllerDescriptor = descriptorBytes;
        }

        public static LocalIpcServer StartUnlocked(
            MasterKeyHandle masterKey,
            byte[] opusId16,
            byte[] octaveId16,
            byte[] userId16,
            ulong nowMs,
            ulong ttlMs = 3_600_000)
        {
            NativeMethods.EnsureAbiCompatible();
            CantusBuffer descBuf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_ipc_server_start_unlocked(
                masterKey.RawId, opusId16, octaveId16, userId16, nowMs, ttlMs, out ulong h, ref descBuf));
            return new LocalIpcServer(h, NativeMethods.TakeAndFree(ref descBuf));
        }

        /// <summary>
        /// Returns the privileged controller descriptor bytes once and wipes the server's cached copy
        /// so the controller bearer token is not retained indefinitely in managed memory.
        /// </summary>
        public byte[] TakeControllerDescriptor()
        {
            if (_controllerDescriptor is null)
            {
                throw new InvalidOperationException("Controller descriptor has already been taken or server is disposed.");
            }
            byte[] copy = (byte[])_controllerDescriptor.Clone();
            CryptographicOperations.ZeroMemory(_controllerDescriptor);
            _controllerDescriptor = null;
            return copy;
        }

        public byte[] IssueAppDescriptor(string appId)
        {
            byte[] appBytes = Encoding.UTF8.GetBytes(appId);
            CantusBuffer descBuf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_ipc_server_issue_app_descriptor(
                _handle.RawId, appBytes, (nuint)appBytes.Length, ref descBuf));
            return NativeMethods.TakeAndFree(ref descBuf);
        }

        public bool RevokeAppToken(string appId)
        {
            byte[] appBytes = Encoding.UTF8.GetBytes(appId);
            NativeMethods.CheckStatus(NativeMethods.cantus_ipc_server_revoke_app_token(
                _handle.RawId, appBytes, (nuint)appBytes.Length, out byte revoked));
            return revoked != 0;
        }

        public void Dispose()
        {
            if (_controllerDescriptor is not null)
            {
                CryptographicOperations.ZeroMemory(_controllerDescriptor);
                _controllerDescriptor = null;
            }
            _handle.Dispose();
        }
    }

    /// <summary>Mode 2 cross-process local OS IPC client requesting isolated per-app keys.</summary>
    public sealed class LocalIpcClient : IDisposable
    {
        private readonly LocalIpcClientHandle _handle;

        private LocalIpcClient(ulong raw) => _handle = new LocalIpcClientHandle(raw);

        public static LocalIpcClient Connect(byte[] descriptorBytes)
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_ipc_client_connect(
                descriptorBytes, (nuint)descriptorBytes.Length, out ulong h));
            return new LocalIpcClient(h);
        }

        /// <summary>Connects to the local Mode 2 OS IPC vault daemon asynchronously.</summary>
        public static Task<LocalIpcClient> ConnectAsync(
            byte[] descriptorBytes,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => Connect(descriptorBytes), cancellationToken);

        public AppSessionGrant RequestAppKey(string appId, ulong nowMs)
        {
            byte[] appBytes = Encoding.UTF8.GetBytes(appId);
            CantusBuffer tokBuf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_ipc_client_request_app_key(
                _handle.RawId, appBytes, (nuint)appBytes.Length, nowMs, out ulong akHandle, ref tokBuf));
            return new AppSessionGrant(new AppKeyHandle(akHandle), NativeMethods.TakeAndFree(ref tokBuf));
        }

        /// <summary>Requests an isolated per-app key from the local Mode 2 IPC daemon asynchronously.</summary>
        public Task<AppSessionGrant> RequestAppKeyAsync(
            string appId,
            ulong nowMs,
            CancellationToken cancellationToken = default) =>
            Task.Run(() => RequestAppKey(appId, nowMs), cancellationToken);

        public void Lock()
        {
            NativeMethods.CheckStatus(NativeMethods.cantus_ipc_client_lock(_handle.RawId));
        }

        public void Dispose() => _handle.Dispose();
    }
}
