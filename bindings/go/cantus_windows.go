//go:build windows && (amd64 || arm64)

package cantus

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const ExpectedABIVersion uint32 = 1

type Status int32

const (
	StatusOK               Status = 0
	StatusInvalidArgument  Status = 1
	StatusInvalidHandle    Status = 2
	StatusCryptoError      Status = 3
	StatusDecryptionFailed Status = 4
	StatusNotFound         Status = 5
	StatusInternalPanic    Status = 99
)

type PaddingProfile uint8

const (
	PaddingExact     PaddingProfile = 0
	PaddingBucket256 PaddingProfile = 1
	PaddingBucket4K  PaddingProfile = 2
)

type Error struct {
	Status  Status
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("cantus error (%d): %s", e.Status, e.Message)
}

type cantusBuffer struct {
	ptr *byte
	len uintptr
	cap uintptr
}

var (
	initOnce sync.Once
	initErr  error

	procAbiVersion        *syscall.LazyProc
	procVersionFourPart   *syscall.LazyProc
	procVersionInfoString *syscall.LazyProc
	procLastError         *syscall.LazyProc
	procBufferFree        *syscall.LazyProc
	procHandleFree        *syscall.LazyProc
	procMasterKeyGen      *syscall.LazyProc
	procDeriveAppKey      *syscall.LazyProc
	procVaultSealApp      *syscall.LazyProc
	procVaultOpenApp      *syscall.LazyProc
	procRecoveryCreate    *syscall.LazyProc
	procRecoveryUnwrap    *syscall.LazyProc
	procKeysigNew         *syscall.LazyProc
	procKeysigAssignRole  *syscall.LazyProc
	procKeysigRevokeRole  *syscall.LazyProc
	procKeysigAddPolicy   *syscall.LazyProc
	procKeysigEvaluate    *syscall.LazyProc
	procStreamCreatePair  *syscall.LazyProc
	procStreamSeal        *syscall.LazyProc
	procStreamOpen        *syscall.LazyProc
	procClefNewMemory     *syscall.LazyProc
	procClefOpenSealed    *syscall.LazyProc
	procClefRegisterUser  *syscall.LazyProc
	procClefLoginPassword *syscall.LazyProc
	procClefVerifyToken   *syscall.LazyProc
	procCadenceNewMemory  *syscall.LazyProc
	procCadenceRelayNew   *syscall.LazyProc
	procCadenceSetText    *syscall.LazyProc
	procCadenceGetText    *syscall.LazyProc
	procCadenceInsertText *syscall.LazyProc
	procCadenceSoftDelete *syscall.LazyProc
	procCadenceRestore    *syscall.LazyProc
	procCadenceShred      *syscall.LazyProc
	procCadenceStatus     *syscall.LazyProc
	procCadenceSync       *syscall.LazyProc
	procEchoStart       *syscall.LazyProc
	procEchoConnect     *syscall.LazyProc
	procEchoServerVer   *syscall.LazyProc
	procEchoRegUser     *syscall.LazyProc
	procEchoInvite      *syscall.LazyProc
	procEchoLoginPw     *syscall.LazyProc
	procEchoAuth        *syscall.LazyProc
	procCadenceSyncEcho *syscall.LazyProc
	procIpcServerStart    *syscall.LazyProc
	procIpcIssueAppDesc   *syscall.LazyProc
	procIpcRevokeAppToken *syscall.LazyProc
	procIpcClientConnect  *syscall.LazyProc
	procIpcRequestAppKey  *syscall.LazyProc
	procIpcClientLock     *syscall.LazyProc
)

// resolveNativeDLLPath returns the absolute path cantus_ffi.dll is loaded from.
//
// The DLL is only ever loaded from an absolute path, never by bare name, so the Windows DLL
// search order (current directory, PATH) is never consulted. By default that path is
// cantus_ffi.dll in the directory of the running executable.
//
// CANTUS_NATIVE_LIB is a development override: when set it must be an absolute path to the DLL.
// A relative value is rejected, not resolved. Anything able to set this variable for the process
// chooses the code that gets loaded, so do not set it in production environments.
func resolveNativeDLLPath() (string, error) {
	if envPath := os.Getenv("CANTUS_NATIVE_LIB"); envPath != "" {
		if !filepath.IsAbs(envPath) {
			return "", fmt.Errorf("CANTUS_NATIVE_LIB must be an absolute path to cantus_ffi.dll; refusing relative value %q", envPath)
		}
		return envPath, nil
	}
	exePath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to resolve executable path for cantus_ffi.dll: %w", err)
	}
	return filepath.Join(filepath.Dir(exePath), "cantus_ffi.dll"), nil
}

func ensureLoaded() error {
	initOnce.Do(func() {
		libPath, err := resolveNativeDLLPath()
		if err != nil {
			initErr = err
			return
		}
		dll := syscall.NewLazyDLL(libPath)
		if err := dll.Load(); err != nil {
			initErr = err
			return
		}
		procAbiVersion = dll.NewProc("cantus_abi_version")
		procVersionFourPart = dll.NewProc("cantus_version_four_part")
		procVersionInfoString = dll.NewProc("cantus_version_info_string")
		procLastError = dll.NewProc("cantus_last_error")
		procBufferFree = dll.NewProc("cantus_buffer_free")
		procHandleFree = dll.NewProc("cantus_handle_free")
		procMasterKeyGen = dll.NewProc("cantus_master_key_generate")
		procDeriveAppKey = dll.NewProc("cantus_master_key_derive_app_key")
		procVaultSealApp = dll.NewProc("cantus_vault_seal_for_app")
		procVaultOpenApp = dll.NewProc("cantus_vault_open_for_app")
		procRecoveryCreate = dll.NewProc("cantus_recovery_kit_create_and_wrap")
		procRecoveryUnwrap = dll.NewProc("cantus_recovery_kit_unwrap")
		procKeysigNew = dll.NewProc("cantus_keysig_new")
		procKeysigAssignRole = dll.NewProc("cantus_keysig_assign_user_role")
		procKeysigRevokeRole = dll.NewProc("cantus_keysig_revoke_user_role")
		procKeysigAddPolicy = dll.NewProc("cantus_keysig_add_role_policy")
		procKeysigEvaluate = dll.NewProc("cantus_keysig_evaluate")
		procStreamCreatePair = dll.NewProc("cantus_stream_create_pair")
		procStreamSeal = dll.NewProc("cantus_stream_seal")
		procStreamOpen = dll.NewProc("cantus_stream_open")
		procClefNewMemory = dll.NewProc("cantus_clef_new_memory")
		procClefOpenSealed = dll.NewProc("cantus_clef_open_sqlite_sealed")
		procClefRegisterUser = dll.NewProc("cantus_clef_register_user")
		procClefLoginPassword = dll.NewProc("cantus_clef_login_password")
		procClefVerifyToken = dll.NewProc("cantus_clef_verify_token")
		procCadenceNewMemory = dll.NewProc("cantus_cadence_new_memory")
		procCadenceRelayNew = dll.NewProc("cantus_cadence_relay_new")
		procCadenceSetText = dll.NewProc("cantus_cadence_set_text_field")
		procCadenceGetText = dll.NewProc("cantus_cadence_get_text_field")
		procCadenceInsertText = dll.NewProc("cantus_cadence_insert_collab_text")
		procCadenceSoftDelete = dll.NewProc("cantus_cadence_soft_delete")
		procCadenceRestore = dll.NewProc("cantus_cadence_restore")
		procCadenceShred = dll.NewProc("cantus_cadence_shred")
		procCadenceStatus = dll.NewProc("cantus_cadence_record_status")
		procCadenceSync = dll.NewProc("cantus_cadence_sync_with_relay")
		procEchoStart = dll.NewProc("cantus_echo_start_in_memory")
		procEchoConnect = dll.NewProc("cantus_echo_connect")
		procEchoServerVer = dll.NewProc("cantus_echo_client_server_version")
		procEchoRegUser = dll.NewProc("cantus_echo_client_register_user_with_invite")
		procEchoInvite = dll.NewProc("cantus_echo_issue_registration_invite")
		procEchoLoginPw = dll.NewProc("cantus_echo_client_login_password")
		procEchoAuth = dll.NewProc("cantus_echo_client_authenticate")
		procCadenceSyncEcho = dll.NewProc("cantus_cadence_sync_with_echo")
		procIpcServerStart = dll.NewProc("cantus_ipc_server_start_unlocked")
		procIpcIssueAppDesc = dll.NewProc("cantus_ipc_server_issue_app_descriptor")
		procIpcRevokeAppToken = dll.NewProc("cantus_ipc_server_revoke_app_token")
		procIpcClientConnect = dll.NewProc("cantus_ipc_client_connect")
		procIpcRequestAppKey = dll.NewProc("cantus_ipc_client_request_app_key")
		procIpcClientLock = dll.NewProc("cantus_ipc_client_lock")

		abi, _, _ := procAbiVersion.Call()
		if uint32(abi) != ExpectedABIVersion {
			initErr = &Error{
				Status:  StatusInvalidArgument,
				Message: fmt.Sprintf("ABI mismatch: expected %d, got %d", ExpectedABIVersion, uint32(abi)),
			}
		}
	})
	return initErr
}

// sliceDataPtr returns the backing pointer for non-empty slices as unsafe.Pointer so callers
// always convert to uintptr directly inside LazyProc.Call(...) paired with runtime.KeepAlive.
func sliceDataPtr(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Pointer(unsafe.SliceData(b))
}

func takeAndFree(buf *cantusBuffer) []byte {
	defer func() {
		procBufferFree.Call(uintptr(unsafe.Pointer(buf)))
		runtime.KeepAlive(buf)
	}()
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	// buf.ptr is a Rust-heap-allocated buffer outside Go GC; copy it immediately before freeing.
	out := make([]byte, int(buf.len))
	copy(out, unsafe.Slice(buf.ptr, int(buf.len)))
	return out
}

func checkStatus(r1 uintptr) error {
	st := Status(int32(r1))
	if st == StatusOK {
		return nil
	}
	var errBuf cantusBuffer
	var detail string
	if er, _, _ := procLastError.Call(uintptr(unsafe.Pointer(&errBuf))); Status(int32(er)) == StatusOK {
		detail = string(takeAndFree(&errBuf))
	}
	runtime.KeepAlive(&errBuf)
	return &Error{Status: st, Message: detail}
}

func ABIVersion() (uint32, error) {
	if err := ensureLoaded(); err != nil {
		return 0, err
	}
	r, _, _ := procAbiVersion.Call()
	return uint32(r), nil
}

func FourPartVersion() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return "", err
	}
	var buf cantusBuffer
	r, _, _ := procVersionFourPart.Call(uintptr(unsafe.Pointer(&buf)))
	runtime.KeepAlive(&buf)
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&buf)), nil
}

func VersionInfoString() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return "", err
	}
	var buf cantusBuffer
	r, _, _ := procVersionInfoString.Call(uintptr(unsafe.Pointer(&buf)))
	runtime.KeepAlive(&buf)
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&buf)), nil
}

// handlePad widens the handle-only structs to 16 bytes so the Go allocator never packs one into
// a shared "tiny" allocation block, where a still-referenced neighbour could keep an unreachable
// owner's finalizer from ever running.
type handlePad [8]byte

type MasterKey struct {
	handle uint64
	_      handlePad
}
type AppKey struct {
	handle uint64
	_      handlePad
}
type PolicyEngine struct {
	handle uint64
	_      handlePad
}

// track registers a finalizer that releases v's native handle if the owner is garbage collected
// without Close having been called. It is only a safety net: Close remains the way to release a
// handle (and wipe the key material behind it) at a known time, because the garbage collector
// gives no guarantee about when, or whether, a finalizer runs.
func track[T interface{ Close() error }](v T) T {
	runtime.SetFinalizer(v, func(c T) { _ = c.Close() })
	return v
}

// freeHandle releases the native handle stored in *h exactly once, even when Close races with
// another Close or with the finalizer, and clears owner's finalizer.
func freeHandle(owner any, h *uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	runtime.SetFinalizer(owner, nil)
	raw := atomic.SwapUint64(h, 0)
	if raw == 0 {
		return nil
	}
	r, _, _ := procHandleFree.Call(uintptr(raw))
	return checkStatus(r)
}

// totpArg encodes an optional TOTP code for the native ABI, where a negative value means "none".
func totpArg(code *uint32) uintptr {
	if code == nil {
		return ^uintptr(0) // int64(-1)
	}
	return uintptr(*code)
}

func GenerateMasterKey() (*MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procMasterKeyGen.Call(uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&MasterKey{handle: h}), nil
}

func RecoverMasterKey(printableKit string, wrapped []byte) (*MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	kitBytes := []byte(printableKit)
	defer clear(kitBytes)
	var h uint64
	r, _, _ := procRecoveryUnwrap.Call(
		uintptr(sliceDataPtr(kitBytes)), uintptr(len(kitBytes)),
		uintptr(sliceDataPtr(wrapped)), uintptr(len(wrapped)),
		uintptr(unsafe.Pointer(&h)),
	)
	runtime.KeepAlive(kitBytes)
	runtime.KeepAlive(wrapped)
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&MasterKey{handle: h}), nil
}

func (m *MasterKey) Close() error {
	if m == nil {
		return nil
	}
	return freeHandle(m, &m.handle)
}

func (m *MasterKey) DeriveAppKey(opusID, octaveID [16]byte, appID string) (*AppKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(m)
	appBytes := []byte(appID)
	var h uint64
	r, _, _ := procDeriveAppKey.Call(
		uintptr(m.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(sliceDataPtr(appBytes)), uintptr(len(appBytes)),
		uintptr(unsafe.Pointer(&h)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(appBytes)
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&AppKey{handle: h}), nil
}

func (m *MasterKey) CreateRecoveryKit() (string, []byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(m)
	var kitBuf, wrapBuf cantusBuffer
	r, _, _ := procRecoveryCreate.Call(
		uintptr(m.handle),
		uintptr(unsafe.Pointer(&kitBuf)),
		uintptr(unsafe.Pointer(&wrapBuf)),
	)
	runtime.KeepAlive(&kitBuf)
	runtime.KeepAlive(&wrapBuf)
	if err := checkStatus(r); err != nil {
		return "", nil, err
	}
	return string(takeAndFree(&kitBuf)), takeAndFree(&wrapBuf), nil
}

func (a *AppKey) Close() error {
	if a == nil {
		return nil
	}
	return freeHandle(a, &a.handle)
}

func (a *AppKey) Seal(opusID, octaveID, recordID [16]byte, version uint64, plaintext []byte, padding PaddingProfile) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(a)
	var out cantusBuffer
	r, _, _ := procVaultSealApp.Call(
		uintptr(a.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(unsafe.Pointer(&recordID[0])),
		uintptr(version),
		uintptr(sliceDataPtr(plaintext)), uintptr(len(plaintext)),
		uintptr(padding),
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(&recordID)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(&out)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func (a *AppKey) Open(opusID, octaveID, recordID [16]byte, version uint64, envelope []byte) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(a)
	var out cantusBuffer
	r, _, _ := procVaultOpenApp.Call(
		uintptr(a.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(unsafe.Pointer(&recordID[0])),
		uintptr(version),
		uintptr(sliceDataPtr(envelope)), uintptr(len(envelope)),
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(&recordID)
	runtime.KeepAlive(envelope)
	runtime.KeepAlive(&out)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func NewPolicyEngine() (*PolicyEngine, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procKeysigNew.Call(uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&PolicyEngine{handle: h}), nil
}

func (p *PolicyEngine) Close() error {
	if p == nil {
		return nil
	}
	return freeHandle(p, &p.handle)
}

func (p *PolicyEngine) AssignUserRole(userID [16]byte, role string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(p)
	rb := []byte(role)
	r, _, _ := procKeysigAssignRole.Call(
		uintptr(p.handle),
		uintptr(unsafe.Pointer(&userID[0])),
		uintptr(sliceDataPtr(rb)), uintptr(len(rb)),
	)
	runtime.KeepAlive(&userID)
	runtime.KeepAlive(rb)
	return checkStatus(r)
}

func (p *PolicyEngine) RevokeUserRole(userID [16]byte, role string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(p)
	rb := []byte(role)
	r, _, _ := procKeysigRevokeRole.Call(
		uintptr(p.handle),
		uintptr(unsafe.Pointer(&userID[0])),
		uintptr(sliceDataPtr(rb)), uintptr(len(rb)),
	)
	runtime.KeepAlive(&userID)
	runtime.KeepAlive(rb)
	return checkStatus(r)
}

func (p *PolicyEngine) AddRolePolicy(policyID string, allow bool, role, action, resourceType string, requireSameOctave bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(p)
	pid, rb, ab, rtb := []byte(policyID), []byte(role), []byte(action), []byte(resourceType)
	var allowU, sameOctU uintptr
	if allow {
		allowU = 1
	}
	if requireSameOctave {
		sameOctU = 1
	}
	r, _, _ := procKeysigAddPolicy.Call(
		uintptr(p.handle),
		uintptr(sliceDataPtr(pid)), uintptr(len(pid)),
		allowU,
		uintptr(sliceDataPtr(rb)), uintptr(len(rb)),
		uintptr(sliceDataPtr(ab)), uintptr(len(ab)),
		uintptr(sliceDataPtr(rtb)), uintptr(len(rtb)),
		sameOctU,
	)
	runtime.KeepAlive(pid)
	runtime.KeepAlive(rb)
	runtime.KeepAlive(ab)
	runtime.KeepAlive(rtb)
	return checkStatus(r)
}

func (p *PolicyEngine) Evaluate(userID, opusID, principalOctave [16]byte, action, resourceType, resourceID string, resourceOctave [16]byte) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(p)
	ab, rtb, ridb := []byte(action), []byte(resourceType), []byte(resourceID)
	var out byte
	r, _, _ := procKeysigEvaluate.Call(
		uintptr(p.handle),
		uintptr(unsafe.Pointer(&userID[0])),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&principalOctave[0])),
		uintptr(sliceDataPtr(ab)), uintptr(len(ab)),
		uintptr(sliceDataPtr(rtb)), uintptr(len(rtb)),
		uintptr(sliceDataPtr(ridb)), uintptr(len(ridb)),
		uintptr(unsafe.Pointer(&resourceOctave[0])),
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(&userID)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&principalOctave)
	runtime.KeepAlive(ab)
	runtime.KeepAlive(rtb)
	runtime.KeepAlive(ridb)
	runtime.KeepAlive(&resourceOctave)
	runtime.KeepAlive(&out)
	if err := checkStatus(r); err != nil {
		return false, err
	}
	return out != 0, nil
}

// DefaultID matches OpusId::DEFAULT and OctaveId::DEFAULT.
var DefaultID = [16]byte{0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}

type StreamSession struct {
	handle uint64
	_      handlePad
}

func CreateStreamPair(opusID, octaveID, groupID [16]byte) (*StreamSession, *StreamSession, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, nil, err
	}
	var h0, h1 uint64
	r, _, _ := procStreamCreatePair.Call(
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(unsafe.Pointer(&groupID[0])),
		uintptr(unsafe.Pointer(&h0)),
		uintptr(unsafe.Pointer(&h1)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(&groupID)
	runtime.KeepAlive(&h0)
	runtime.KeepAlive(&h1)
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return track(&StreamSession{handle: h0}), track(&StreamSession{handle: h1}), nil
}

func (s *StreamSession) Close() error {
	if s == nil {
		return nil
	}
	return freeHandle(s, &s.handle)
}

func (s *StreamSession) Seal(plaintext []byte, padding PaddingProfile) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(s)
	var out cantusBuffer
	r, _, _ := procStreamSeal.Call(
		uintptr(s.handle),
		uintptr(sliceDataPtr(plaintext)), uintptr(len(plaintext)),
		uintptr(padding),
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(&out)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func (s *StreamSession) Open(envelope []byte) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(s)
	var out cantusBuffer
	r, _, _ := procStreamOpen.Call(
		uintptr(s.handle),
		uintptr(sliceDataPtr(envelope)), uintptr(len(envelope)),
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(envelope)
	runtime.KeepAlive(&out)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

type ClefService struct {
	handle uint64
	_      handlePad
}

func NewClefMemory(fastTestKdf bool) (*ClefService, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var fast uintptr
	if fastTestKdf {
		fast = 1
	}
	var h uint64
	r, _, _ := procClefNewMemory.Call(fast, uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&ClefService{handle: h}), nil
}

// OpenClefSqliteSealed opens a persistent SQLite-backed Clef service whose sidecar key file
// (dbPath + ".keys", holding the signing key, TOTP sealing key and OPAQUE setup) is sealed under
// passphrase. A missing sidecar is created sealed; an existing one must unseal with the same
// non-empty passphrase, otherwise an error is returned.
func OpenClefSqliteSealed(dbPath, passphrase string, fastTestKdf bool) (*ClefService, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	db, pb := []byte(dbPath), []byte(passphrase)
	defer clear(pb)
	var fast uintptr
	if fastTestKdf {
		fast = 1
	}
	var h uint64
	r, _, _ := procClefOpenSealed.Call(
		uintptr(sliceDataPtr(db)), uintptr(len(db)),
		uintptr(sliceDataPtr(pb)), uintptr(len(pb)),
		fast,
		uintptr(unsafe.Pointer(&h)),
	)
	runtime.KeepAlive(db)
	runtime.KeepAlive(pb)
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&ClefService{handle: h}), nil
}

func (c *ClefService) Close() error {
	if c == nil {
		return nil
	}
	return freeHandle(c, &c.handle)
}

func (c *ClefService) RegisterUser(opusID, octaveID [16]byte, username, password string, nowMs uint64) ([16]byte, *MasterKey, string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var uid [16]byte
	var mk uint64
	var kitBuf cantusBuffer
	r, _, _ := procClefRegisterUser.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(sliceDataPtr(ub)), uintptr(len(ub)),
		uintptr(sliceDataPtr(pb)), uintptr(len(pb)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&uid[0])),
		uintptr(unsafe.Pointer(&mk)),
		uintptr(unsafe.Pointer(&kitBuf)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(ub)
	runtime.KeepAlive(pb)
	runtime.KeepAlive(&uid)
	runtime.KeepAlive(&mk)
	runtime.KeepAlive(&kitBuf)
	if err := checkStatus(r); err != nil {
		return uid, nil, "", err
	}
	return uid, track(&MasterKey{handle: mk}), string(takeAndFree(&kitBuf)), nil
}

func (c *ClefService) LoginPassword(opusID [16]byte, username, password string, nowMs uint64) ([]byte, *MasterKey, error) {
	return c.LoginPasswordWithTotp(opusID, username, password, nowMs, nil)
}

// LoginPasswordWithTotp is LoginPassword for accounts with TOTP enabled: totpCode points at the
// current code, or is nil to send no code.
func (c *ClefService) LoginPasswordWithTotp(opusID [16]byte, username, password string, nowMs uint64, totpCode *uint32) ([]byte, *MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var tokBuf cantusBuffer
	var mk uint64
	r, _, _ := procClefLoginPassword.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(sliceDataPtr(ub)), uintptr(len(ub)),
		uintptr(sliceDataPtr(pb)), uintptr(len(pb)),
		totpArg(totpCode),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&tokBuf)),
		uintptr(unsafe.Pointer(&mk)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(ub)
	runtime.KeepAlive(pb)
	runtime.KeepAlive(&tokBuf)
	runtime.KeepAlive(&mk)
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return takeAndFree(&tokBuf), track(&MasterKey{handle: mk}), nil
}

func (c *ClefService) VerifyToken(token []byte, nowMs uint64) ([16]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	var uid [16]byte
	r, _, _ := procClefVerifyToken.Call(
		uintptr(c.handle),
		uintptr(sliceDataPtr(token)), uintptr(len(token)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&uid[0])),
	)
	runtime.KeepAlive(token)
	runtime.KeepAlive(&uid)
	return uid, checkStatus(r)
}

type BlindRelay struct {
	handle uint64
	_      handlePad
}

func NewBlindRelay() (*BlindRelay, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procCadenceRelayNew.Call(uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&BlindRelay{handle: h}), nil
}

func (b *BlindRelay) Close() error {
	if b == nil {
		return nil
	}
	return freeHandle(b, &b.handle)
}

type CadenceEngine struct {
	handle uint64
	_      handlePad
}

func NewCadenceMemory(opusID, octaveID, deviceID [16]byte, nowMs uint64) (*CadenceEngine, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procCadenceNewMemory.Call(
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(unsafe.Pointer(&deviceID[0])),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&h)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(&deviceID)
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&CadenceEngine{handle: h}), nil
}

func (e *CadenceEngine) Close() error {
	if e == nil {
		return nil
	}
	return freeHandle(e, &e.handle)
}

func (e *CadenceEngine) SetTextField(ak *AppKey, recID [16]byte, col, field, val string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(ak)
	cb, fb, vb := []byte(col), []byte(field), []byte(val)
	r, _, _ := procCadenceSetText.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(sliceDataPtr(cb)), uintptr(len(cb)),
		uintptr(sliceDataPtr(fb)), uintptr(len(fb)),
		uintptr(sliceDataPtr(vb)), uintptr(len(vb)),
		uintptr(nowMs),
	)
	runtime.KeepAlive(&recID)
	runtime.KeepAlive(cb)
	runtime.KeepAlive(fb)
	runtime.KeepAlive(vb)
	return checkStatus(r)
}

func (e *CadenceEngine) GetTextField(ak *AppKey, recID [16]byte, field string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(ak)
	fb := []byte(field)
	var out cantusBuffer
	r, _, _ := procCadenceGetText.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(sliceDataPtr(fb)), uintptr(len(fb)), uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(&recID)
	runtime.KeepAlive(fb)
	runtime.KeepAlive(&out)
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&out)), nil
}

func (e *CadenceEngine) InsertCollabText(ak *AppKey, recID [16]byte, col, field string, pos uint, text string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(ak)
	cb, fb, tb := []byte(col), []byte(field), []byte(text)
	r, _, _ := procCadenceInsertText.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(sliceDataPtr(cb)), uintptr(len(cb)),
		uintptr(sliceDataPtr(fb)), uintptr(len(fb)),
		uintptr(pos),
		uintptr(sliceDataPtr(tb)), uintptr(len(tb)),
		uintptr(nowMs),
	)
	runtime.KeepAlive(&recID)
	runtime.KeepAlive(cb)
	runtime.KeepAlive(fb)
	runtime.KeepAlive(tb)
	return checkStatus(r)
}

func (e *CadenceEngine) SoftDelete(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(ak)
	cb := []byte(col)
	r, _, _ := procCadenceSoftDelete.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(sliceDataPtr(cb)), uintptr(len(cb)), uintptr(nowMs),
	)
	runtime.KeepAlive(&recID)
	runtime.KeepAlive(cb)
	return checkStatus(r)
}

func (e *CadenceEngine) Restore(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(ak)
	cb := []byte(col)
	r, _, _ := procCadenceRestore.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(sliceDataPtr(cb)), uintptr(len(cb)), uintptr(nowMs),
	)
	runtime.KeepAlive(&recID)
	runtime.KeepAlive(cb)
	return checkStatus(r)
}

func (e *CadenceEngine) Shred(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(ak)
	cb := []byte(col)
	r, _, _ := procCadenceShred.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(sliceDataPtr(cb)), uintptr(len(cb)), uintptr(nowMs),
	)
	runtime.KeepAlive(&recID)
	runtime.KeepAlive(cb)
	return checkStatus(r)
}

func (e *CadenceEngine) RecordStatus(ak *AppKey, recID [16]byte) (uint8, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(ak)
	var st byte
	r, _, _ := procCadenceStatus.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(unsafe.Pointer(&st)),
	)
	runtime.KeepAlive(&recID)
	runtime.KeepAlive(&st)
	return st, checkStatus(r)
}

func (e *CadenceEngine) SyncWith(relay *BlindRelay, cursor string, ak *AppKey, nowMs uint64) (uint64, uint64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(relay)
	defer runtime.KeepAlive(ak)
	cb := []byte(cursor)
	var pushed, applied uint64
	r, _, _ := procCadenceSync.Call(
		uintptr(e.handle), uintptr(relay.handle),
		uintptr(sliceDataPtr(cb)), uintptr(len(cb)),
		uintptr(ak.handle), uintptr(nowMs),
		uintptr(unsafe.Pointer(&pushed)), uintptr(unsafe.Pointer(&applied)),
	)
	runtime.KeepAlive(cb)
	runtime.KeepAlive(&pushed)
	runtime.KeepAlive(&applied)
	return pushed, applied, checkStatus(r)
}

func (e *CadenceEngine) SyncWithEcho(client *EchoClient, cursor string, ak *AppKey, nowMs uint64) (uint64, uint64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(e)
	defer runtime.KeepAlive(client)
	defer runtime.KeepAlive(ak)
	cb := []byte(cursor)
	var pushed, applied uint64
	r, _, _ := procCadenceSyncEcho.Call(
		uintptr(e.handle), uintptr(client.handle),
		uintptr(sliceDataPtr(cb)), uintptr(len(cb)),
		uintptr(ak.handle), uintptr(nowMs),
		uintptr(unsafe.Pointer(&pushed)), uintptr(unsafe.Pointer(&applied)),
	)
	runtime.KeepAlive(cb)
	runtime.KeepAlive(&pushed)
	runtime.KeepAlive(&applied)
	return pushed, applied, checkStatus(r)
}

type EchoServer struct {
	handle           uint64
	LocalAddr        string
	NodeVerifyingKey [32]byte
}

func StartEchoInMemory(bindAddr string) (*EchoServer, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	bb := []byte(bindAddr)
	var h uint64
	var addrBuf cantusBuffer
	var vk [32]byte
	r, _, _ := procEchoStart.Call(
		uintptr(sliceDataPtr(bb)), uintptr(len(bb)),
		uintptr(unsafe.Pointer(&h)),
		uintptr(unsafe.Pointer(&addrBuf)),
		uintptr(unsafe.Pointer(&vk[0])),
	)
	runtime.KeepAlive(bb)
	runtime.KeepAlive(&h)
	runtime.KeepAlive(&addrBuf)
	runtime.KeepAlive(&vk)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&EchoServer{
		handle:           h,
		LocalAddr:        string(takeAndFree(&addrBuf)),
		NodeVerifyingKey: vk,
	}), nil
}

// IssueRegistrationInvite mints a single-use invite for registering one user into the given
// Opus and Octave, valid for ttlMs. Pass it to EchoClient.RegisterUserWithInvite.
func (s *EchoServer) IssueRegistrationInvite(opusID, octaveID [16]byte, ttlMs uint64) ([32]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(s)
	var invite [32]byte
	r, _, _ := procEchoInvite.Call(
		uintptr(s.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(ttlMs),
		uintptr(unsafe.Pointer(&invite[0])),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(&invite)
	return invite, checkStatus(r)
}

func (s *EchoServer) Close() error {
	if s == nil {
		return nil
	}
	return freeHandle(s, &s.handle)
}

type EchoClient struct {
	handle uint64
	_      handlePad
}

func ConnectEcho(addr string, expectedNodeVK [32]byte) (*EchoClient, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	ab := []byte(addr)
	var h uint64
	r, _, _ := procEchoConnect.Call(
		uintptr(sliceDataPtr(ab)), uintptr(len(ab)),
		uintptr(unsafe.Pointer(&expectedNodeVK[0])),
		uintptr(unsafe.Pointer(&h)),
	)
	runtime.KeepAlive(ab)
	runtime.KeepAlive(&expectedNodeVK)
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&EchoClient{handle: h}), nil
}

func (c *EchoClient) ServerVersion() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	var out cantusBuffer
	r, _, _ := procEchoServerVer.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(&out)
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&out)), nil
}

func (c *EchoClient) RegisterUser(opusID, octaveID [16]byte, username, password string, nowMs uint64) ([16]byte, *MasterKey, string, error) {
	return c.RegisterUserWithInvite(opusID, octaveID, username, password, nil, nowMs)
}

// RegisterUserWithInvite is RegisterUser presenting a single-use registration invite (nil sends
// none). An invite-only relay requires one, and it is the only way to join an existing Octave.
func (c *EchoClient) RegisterUserWithInvite(opusID, octaveID [16]byte, username, password string, invite *[32]byte, nowMs uint64) ([16]byte, *MasterKey, string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var uid [16]byte
	var mk uint64
	var kitBuf cantusBuffer
	r, _, _ := procEchoRegUser.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(sliceDataPtr(ub)), uintptr(len(ub)),
		uintptr(sliceDataPtr(pb)), uintptr(len(pb)),
		uintptr(unsafe.Pointer(invite)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&uid[0])),
		uintptr(unsafe.Pointer(&mk)),
		uintptr(unsafe.Pointer(&kitBuf)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(ub)
	runtime.KeepAlive(pb)
	runtime.KeepAlive(invite)
	runtime.KeepAlive(&uid)
	runtime.KeepAlive(&mk)
	runtime.KeepAlive(&kitBuf)
	if err := checkStatus(r); err != nil {
		return uid, nil, "", err
	}
	return uid, track(&MasterKey{handle: mk}), string(takeAndFree(&kitBuf)), nil
}

func (c *EchoClient) LoginPassword(opusID [16]byte, username, password string) ([]byte, *MasterKey, error) {
	return c.LoginPasswordWithTotp(opusID, username, password, nil)
}

// LoginPasswordWithTotp is LoginPassword for accounts with TOTP enabled: totpCode points at the
// current code, or is nil to send no code.
func (c *EchoClient) LoginPasswordWithTotp(opusID [16]byte, username, password string, totpCode *uint32) ([]byte, *MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var tokBuf cantusBuffer
	var mk uint64
	r, _, _ := procEchoLoginPw.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(sliceDataPtr(ub)), uintptr(len(ub)),
		uintptr(sliceDataPtr(pb)), uintptr(len(pb)),
		totpArg(totpCode),
		uintptr(unsafe.Pointer(&tokBuf)),
		uintptr(unsafe.Pointer(&mk)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(ub)
	runtime.KeepAlive(pb)
	runtime.KeepAlive(&tokBuf)
	runtime.KeepAlive(&mk)
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return takeAndFree(&tokBuf), track(&MasterKey{handle: mk}), nil
}

func (c *EchoClient) Authenticate(token []byte) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	r, _, _ := procEchoAuth.Call(
		uintptr(c.handle),
		uintptr(sliceDataPtr(token)), uintptr(len(token)),
	)
	runtime.KeepAlive(token)
	return checkStatus(r)
}

func (c *EchoClient) Close() error {
	if c == nil {
		return nil
	}
	return freeHandle(c, &c.handle)
}

type LocalIpcServer struct {
	handle         uint64
	controllerDesc []byte
}

func StartLocalIpcUnlocked(mk *MasterKey, opusID, octaveID, userID [16]byte, nowMs, ttlMs uint64) (*LocalIpcServer, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(mk)
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	var descBuf cantusBuffer
	r, _, _ := procIpcServerStart.Call(
		uintptr(mk.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(unsafe.Pointer(&userID[0])),
		uintptr(nowMs),
		uintptr(ttlMs),
		uintptr(unsafe.Pointer(&h)),
		uintptr(unsafe.Pointer(&descBuf)),
	)
	runtime.KeepAlive(&opusID)
	runtime.KeepAlive(&octaveID)
	runtime.KeepAlive(&userID)
	runtime.KeepAlive(&h)
	runtime.KeepAlive(&descBuf)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&LocalIpcServer{
		handle:         h,
		controllerDesc: takeAndFree(&descBuf),
	}), nil
}

// TakeControllerDescriptor returns the privileged controller descriptor bytes once and wipes the
// server's cached copy so the controller bearer token is not retained indefinitely in Go memory.
func (s *LocalIpcServer) TakeControllerDescriptor() ([]byte, error) {
	if s == nil || len(s.controllerDesc) == 0 {
		return nil, &Error{
			Status:  StatusInvalidArgument,
			Message: "controller descriptor has already been taken or server is closed",
		}
	}
	out := make([]byte, len(s.controllerDesc))
	copy(out, s.controllerDesc)
	clear(s.controllerDesc)
	s.controllerDesc = nil
	return out, nil
}

func (s *LocalIpcServer) IssueAppDescriptor(appID string) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(s)
	ab := []byte(appID)
	var descBuf cantusBuffer
	r, _, _ := procIpcIssueAppDesc.Call(
		uintptr(s.handle),
		uintptr(sliceDataPtr(ab)), uintptr(len(ab)),
		uintptr(unsafe.Pointer(&descBuf)),
	)
	runtime.KeepAlive(ab)
	runtime.KeepAlive(&descBuf)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&descBuf), nil
}

func (s *LocalIpcServer) RevokeAppToken(appID string) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(s)
	ab := []byte(appID)
	var revoked byte
	r, _, _ := procIpcRevokeAppToken.Call(
		uintptr(s.handle),
		uintptr(sliceDataPtr(ab)), uintptr(len(ab)),
		uintptr(unsafe.Pointer(&revoked)),
	)
	runtime.KeepAlive(ab)
	runtime.KeepAlive(&revoked)
	if err := checkStatus(r); err != nil {
		return false, err
	}
	return revoked != 0, nil
}

func (s *LocalIpcServer) Close() error {
	if s == nil {
		return nil
	}
	if len(s.controllerDesc) > 0 {
		clear(s.controllerDesc)
		s.controllerDesc = nil
	}
	return freeHandle(s, &s.handle)
}

type LocalIpcClient struct {
	handle uint64
	_      handlePad
}

func ConnectLocalIpc(descriptor []byte) (*LocalIpcClient, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procIpcClientConnect.Call(
		uintptr(sliceDataPtr(descriptor)), uintptr(len(descriptor)),
		uintptr(unsafe.Pointer(&h)),
	)
	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(&h)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return track(&LocalIpcClient{handle: h}), nil
}

func (c *LocalIpcClient) RequestAppKey(appID string, nowMs uint64) (*AppKey, []byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	ab := []byte(appID)
	var akH uint64
	var tokBuf cantusBuffer
	r, _, _ := procIpcRequestAppKey.Call(
		uintptr(c.handle),
		uintptr(sliceDataPtr(ab)), uintptr(len(ab)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&akH)),
		uintptr(unsafe.Pointer(&tokBuf)),
	)
	runtime.KeepAlive(ab)
	runtime.KeepAlive(&akH)
	runtime.KeepAlive(&tokBuf)
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return track(&AppKey{handle: akH}), takeAndFree(&tokBuf), nil
}

func (c *LocalIpcClient) Lock() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer runtime.KeepAlive(c)
	r, _, _ := procIpcClientLock.Call(uintptr(c.handle))
	return checkStatus(r)
}

func (c *LocalIpcClient) Close() error {
	if c == nil {
		return nil
	}
	return freeHandle(c, &c.handle)
}
