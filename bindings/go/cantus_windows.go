//go:build windows

package cantus

import (
	"fmt"
	"os"
	"sync"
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
	ptr uintptr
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
	procBrokerStart       *syscall.LazyProc
	procBrokerConnect     *syscall.LazyProc
	procBrokerServerVer   *syscall.LazyProc
	procBrokerRegUser     *syscall.LazyProc
	procBrokerLoginPw     *syscall.LazyProc
	procBrokerAuth        *syscall.LazyProc
	procCadenceSyncBroker *syscall.LazyProc
	procIpcServerStart    *syscall.LazyProc
	procIpcIssueAppDesc   *syscall.LazyProc
	procIpcClientConnect  *syscall.LazyProc
	procIpcRequestAppKey  *syscall.LazyProc
	procIpcClientLock     *syscall.LazyProc
)

func ensureLoaded() error {
	initOnce.Do(func() {
		libPath := os.Getenv("CANTUS_NATIVE_LIB")
		if libPath == "" {
			libPath = "cantus_ffi.dll"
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
		procBrokerStart = dll.NewProc("cantus_broker_start_in_memory")
		procBrokerConnect = dll.NewProc("cantus_broker_connect")
		procBrokerServerVer = dll.NewProc("cantus_broker_client_server_version")
		procBrokerRegUser = dll.NewProc("cantus_broker_client_register_user")
		procBrokerLoginPw = dll.NewProc("cantus_broker_client_login_password")
		procBrokerAuth = dll.NewProc("cantus_broker_client_authenticate")
		procCadenceSyncBroker = dll.NewProc("cantus_cadence_sync_with_broker")
		procIpcServerStart = dll.NewProc("cantus_ipc_server_start_unlocked")
		procIpcIssueAppDesc = dll.NewProc("cantus_ipc_server_issue_app_descriptor")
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

func slicePtr(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&b[0]))
}

func takeAndFree(buf *cantusBuffer) []byte {
	defer procBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	if buf.ptr == 0 || buf.len == 0 {
		return nil
	}
	src := unsafe.Slice((*byte)(unsafe.Pointer(buf.ptr)), int(buf.len))
	out := make([]byte, len(src))
	copy(out, src)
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
	if err := ensureLoaded(); err != nil {
		return "", err
	}
	var buf cantusBuffer
	r, _, _ := procVersionFourPart.Call(uintptr(unsafe.Pointer(&buf)))
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&buf)), nil
}

func VersionInfoString() (string, error) {
	if err := ensureLoaded(); err != nil {
		return "", err
	}
	var buf cantusBuffer
	r, _, _ := procVersionInfoString.Call(uintptr(unsafe.Pointer(&buf)))
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&buf)), nil
}

type MasterKey struct{ handle uint64 }
type AppKey struct{ handle uint64 }
type PolicyEngine struct{ handle uint64 }

func GenerateMasterKey() (*MasterKey, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procMasterKeyGen.Call(uintptr(unsafe.Pointer(&h)))
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &MasterKey{handle: h}, nil
}

func RecoverMasterKey(printableKit string, wrapped []byte) (*MasterKey, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	kitBytes := []byte(printableKit)
	var h uint64
	r, _, _ := procRecoveryUnwrap.Call(
		slicePtr(kitBytes), uintptr(len(kitBytes)),
		slicePtr(wrapped), uintptr(len(wrapped)),
		uintptr(unsafe.Pointer(&h)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &MasterKey{handle: h}, nil
}

func (m *MasterKey) Close() error {
	if m == nil || m.handle == 0 {
		return nil
	}
	h := m.handle
	m.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

func (m *MasterKey) DeriveAppKey(opusID, octaveID [16]byte, appID string) (*AppKey, error) {
	appBytes := []byte(appID)
	var h uint64
	r, _, _ := procDeriveAppKey.Call(
		uintptr(m.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		slicePtr(appBytes), uintptr(len(appBytes)),
		uintptr(unsafe.Pointer(&h)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &AppKey{handle: h}, nil
}

func (m *MasterKey) CreateRecoveryKit() (string, []byte, error) {
	var kitBuf, wrapBuf cantusBuffer
	r, _, _ := procRecoveryCreate.Call(
		uintptr(m.handle),
		uintptr(unsafe.Pointer(&kitBuf)),
		uintptr(unsafe.Pointer(&wrapBuf)),
	)
	if err := checkStatus(r); err != nil {
		return "", nil, err
	}
	return string(takeAndFree(&kitBuf)), takeAndFree(&wrapBuf), nil
}

func (a *AppKey) Close() error {
	if a == nil || a.handle == 0 {
		return nil
	}
	h := a.handle
	a.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

func (a *AppKey) Seal(opusID, octaveID, recordID [16]byte, version uint64, plaintext []byte, padding PaddingProfile) ([]byte, error) {
	var out cantusBuffer
	r, _, _ := procVaultSealApp.Call(
		uintptr(a.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(unsafe.Pointer(&recordID[0])),
		uintptr(version),
		slicePtr(plaintext), uintptr(len(plaintext)),
		uintptr(padding),
		uintptr(unsafe.Pointer(&out)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func (a *AppKey) Open(opusID, octaveID, recordID [16]byte, version uint64, envelope []byte) ([]byte, error) {
	var out cantusBuffer
	r, _, _ := procVaultOpenApp.Call(
		uintptr(a.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		uintptr(unsafe.Pointer(&recordID[0])),
		uintptr(version),
		slicePtr(envelope), uintptr(len(envelope)),
		uintptr(unsafe.Pointer(&out)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func NewPolicyEngine() (*PolicyEngine, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procKeysigNew.Call(uintptr(unsafe.Pointer(&h)))
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &PolicyEngine{handle: h}, nil
}

func (p *PolicyEngine) Close() error {
	if p == nil || p.handle == 0 {
		return nil
	}
	h := p.handle
	p.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

func (p *PolicyEngine) AssignUserRole(userID [16]byte, role string) error {
	rb := []byte(role)
	r, _, _ := procKeysigAssignRole.Call(
		uintptr(p.handle),
		uintptr(unsafe.Pointer(&userID[0])),
		slicePtr(rb), uintptr(len(rb)),
	)
	return checkStatus(r)
}

func (p *PolicyEngine) RevokeUserRole(userID [16]byte, role string) error {
	rb := []byte(role)
	r, _, _ := procKeysigRevokeRole.Call(
		uintptr(p.handle),
		uintptr(unsafe.Pointer(&userID[0])),
		slicePtr(rb), uintptr(len(rb)),
	)
	return checkStatus(r)
}

func (p *PolicyEngine) AddRolePolicy(policyID string, allow bool, role, action, resourceType string, requireSameOctave bool) error {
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
		slicePtr(pid), uintptr(len(pid)),
		allowU,
		slicePtr(rb), uintptr(len(rb)),
		slicePtr(ab), uintptr(len(ab)),
		slicePtr(rtb), uintptr(len(rtb)),
		sameOctU,
	)
	return checkStatus(r)
}

func (p *PolicyEngine) Evaluate(userID, opusID, principalOctave [16]byte, action, resourceType, resourceID string, resourceOctave [16]byte) (bool, error) {
	ab, rtb, ridb := []byte(action), []byte(resourceType), []byte(resourceID)
	var out byte
	r, _, _ := procKeysigEvaluate.Call(
		uintptr(p.handle),
		uintptr(unsafe.Pointer(&userID[0])),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&principalOctave[0])),
		slicePtr(ab), uintptr(len(ab)),
		slicePtr(rtb), uintptr(len(rtb)),
		slicePtr(ridb), uintptr(len(ridb)),
		uintptr(unsafe.Pointer(&resourceOctave[0])),
		uintptr(unsafe.Pointer(&out)),
	)
	if err := checkStatus(r); err != nil {
		return false, err
	}
	return out != 0, nil
}

// DefaultID matches OpusId::DEFAULT and OctaveId::DEFAULT.
var DefaultID = [16]byte{0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}

type StreamSession struct{ handle uint64 }

func CreateStreamPair(opusID, octaveID, groupID [16]byte) (*StreamSession, *StreamSession, error) {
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
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return &StreamSession{handle: h0}, &StreamSession{handle: h1}, nil
}

func (s *StreamSession) Close() error {
	if s == nil || s.handle == 0 {
		return nil
	}
	h := s.handle
	s.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

func (s *StreamSession) Seal(plaintext []byte, padding PaddingProfile) ([]byte, error) {
	var out cantusBuffer
	r, _, _ := procStreamSeal.Call(
		uintptr(s.handle),
		slicePtr(plaintext), uintptr(len(plaintext)),
		uintptr(padding),
		uintptr(unsafe.Pointer(&out)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func (s *StreamSession) Open(envelope []byte) ([]byte, error) {
	var out cantusBuffer
	r, _, _ := procStreamOpen.Call(
		uintptr(s.handle),
		slicePtr(envelope), uintptr(len(envelope)),
		uintptr(unsafe.Pointer(&out)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

type ClefService struct{ handle uint64 }

func NewClefMemory(fastTestKdf bool) (*ClefService, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var fast uintptr
	if fastTestKdf {
		fast = 1
	}
	var h uint64
	r, _, _ := procClefNewMemory.Call(fast, uintptr(unsafe.Pointer(&h)))
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &ClefService{handle: h}, nil
}

func (c *ClefService) Close() error {
	if c == nil || c.handle == 0 {
		return nil
	}
	h := c.handle
	c.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

func (c *ClefService) RegisterUser(opusID, octaveID [16]byte, username, password string, nowMs uint64) ([16]byte, *MasterKey, string, error) {
	ub, pb := []byte(username), []byte(password)
	var uid [16]byte
	var mk uint64
	var kitBuf cantusBuffer
	r, _, _ := procClefRegisterUser.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		slicePtr(ub), uintptr(len(ub)),
		slicePtr(pb), uintptr(len(pb)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&uid[0])),
		uintptr(unsafe.Pointer(&mk)),
		uintptr(unsafe.Pointer(&kitBuf)),
	)
	if err := checkStatus(r); err != nil {
		return uid, nil, "", err
	}
	return uid, &MasterKey{handle: mk}, string(takeAndFree(&kitBuf)), nil
}

func (c *ClefService) LoginPassword(opusID [16]byte, username, password string, nowMs uint64) ([]byte, *MasterKey, error) {
	ub, pb := []byte(username), []byte(password)
	var tokBuf cantusBuffer
	var mk uint64
	negOne := int64(-1)
	r, _, _ := procClefLoginPassword.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		slicePtr(ub), uintptr(len(ub)),
		slicePtr(pb), uintptr(len(pb)),
		uintptr(negOne),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&tokBuf)),
		uintptr(unsafe.Pointer(&mk)),
	)
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return takeAndFree(&tokBuf), &MasterKey{handle: mk}, nil
}

func (c *ClefService) VerifyToken(token []byte, nowMs uint64) ([16]byte, error) {
	var uid [16]byte
	r, _, _ := procClefVerifyToken.Call(
		uintptr(c.handle),
		slicePtr(token), uintptr(len(token)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&uid[0])),
	)
	return uid, checkStatus(r)
}

type BlindRelay struct{ handle uint64 }

func NewBlindRelay() (*BlindRelay, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procCadenceRelayNew.Call(uintptr(unsafe.Pointer(&h)))
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &BlindRelay{handle: h}, nil
}

func (b *BlindRelay) Close() error {
	if b == nil || b.handle == 0 {
		return nil
	}
	h := b.handle
	b.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

type CadenceEngine struct{ handle uint64 }

func NewCadenceMemory(opusID, octaveID, deviceID [16]byte, nowMs uint64) (*CadenceEngine, error) {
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
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &CadenceEngine{handle: h}, nil
}

func (e *CadenceEngine) Close() error {
	if e == nil || e.handle == 0 {
		return nil
	}
	h := e.handle
	e.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

func (e *CadenceEngine) SetTextField(ak *AppKey, recID [16]byte, col, field, val string, nowMs uint64) error {
	cb, fb, vb := []byte(col), []byte(field), []byte(val)
	r, _, _ := procCadenceSetText.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		slicePtr(cb), uintptr(len(cb)),
		slicePtr(fb), uintptr(len(fb)),
		slicePtr(vb), uintptr(len(vb)),
		uintptr(nowMs),
	)
	return checkStatus(r)
}

func (e *CadenceEngine) GetTextField(ak *AppKey, recID [16]byte, field string) (string, error) {
	fb := []byte(field)
	var out cantusBuffer
	r, _, _ := procCadenceGetText.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		slicePtr(fb), uintptr(len(fb)), uintptr(unsafe.Pointer(&out)),
	)
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&out)), nil
}

func (e *CadenceEngine) InsertCollabText(ak *AppKey, recID [16]byte, col, field string, pos uint, text string, nowMs uint64) error {
	cb, fb, tb := []byte(col), []byte(field), []byte(text)
	r, _, _ := procCadenceInsertText.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		slicePtr(cb), uintptr(len(cb)),
		slicePtr(fb), uintptr(len(fb)),
		uintptr(pos),
		slicePtr(tb), uintptr(len(tb)),
		uintptr(nowMs),
	)
	return checkStatus(r)
}

func (e *CadenceEngine) SoftDelete(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	cb := []byte(col)
	r, _, _ := procCadenceSoftDelete.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		slicePtr(cb), uintptr(len(cb)), uintptr(nowMs),
	)
	return checkStatus(r)
}

func (e *CadenceEngine) Restore(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	cb := []byte(col)
	r, _, _ := procCadenceRestore.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		slicePtr(cb), uintptr(len(cb)), uintptr(nowMs),
	)
	return checkStatus(r)
}

func (e *CadenceEngine) Shred(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	cb := []byte(col)
	r, _, _ := procCadenceShred.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		slicePtr(cb), uintptr(len(cb)), uintptr(nowMs),
	)
	return checkStatus(r)
}

func (e *CadenceEngine) RecordStatus(ak *AppKey, recID [16]byte) (uint8, error) {
	var st byte
	r, _, _ := procCadenceStatus.Call(
		uintptr(e.handle), uintptr(ak.handle), uintptr(unsafe.Pointer(&recID[0])),
		uintptr(unsafe.Pointer(&st)),
	)
	return st, checkStatus(r)
}

func (e *CadenceEngine) SyncWith(relay *BlindRelay, cursor string, ak *AppKey, nowMs uint64) (uint64, uint64, error) {
	cb := []byte(cursor)
	var pushed, applied uint64
	r, _, _ := procCadenceSync.Call(
		uintptr(e.handle), uintptr(relay.handle),
		slicePtr(cb), uintptr(len(cb)),
		uintptr(ak.handle), uintptr(nowMs),
		uintptr(unsafe.Pointer(&pushed)), uintptr(unsafe.Pointer(&applied)),
	)
	return pushed, applied, checkStatus(r)
}

func (e *CadenceEngine) SyncWithBroker(client *BrokerClient, cursor string, ak *AppKey, nowMs uint64) (uint64, uint64, error) {
	cb := []byte(cursor)
	var pushed, applied uint64
	r, _, _ := procCadenceSyncBroker.Call(
		uintptr(e.handle), uintptr(client.handle),
		slicePtr(cb), uintptr(len(cb)),
		uintptr(ak.handle), uintptr(nowMs),
		uintptr(unsafe.Pointer(&pushed)), uintptr(unsafe.Pointer(&applied)),
	)
	return pushed, applied, checkStatus(r)
}

type BrokerServer struct {
	handle           uint64
	LocalAddr        string
	NodeVerifyingKey [32]byte
}

func StartBrokerInMemory(bindAddr string) (*BrokerServer, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	bb := []byte(bindAddr)
	var h uint64
	var addrBuf cantusBuffer
	var vk [32]byte
	r, _, _ := procBrokerStart.Call(
		slicePtr(bb), uintptr(len(bb)),
		uintptr(unsafe.Pointer(&h)),
		uintptr(unsafe.Pointer(&addrBuf)),
		uintptr(unsafe.Pointer(&vk[0])),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &BrokerServer{
		handle:           h,
		LocalAddr:        string(takeAndFree(&addrBuf)),
		NodeVerifyingKey: vk,
	}, nil
}

func (s *BrokerServer) Close() error {
	if s == nil || s.handle == 0 {
		return nil
	}
	h := s.handle
	s.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

type BrokerClient struct{ handle uint64 }

func ConnectBroker(addr string, expectedNodeVK *[32]byte) (*BrokerClient, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	ab := []byte(addr)
	var vkPtr uintptr
	if expectedNodeVK != nil {
		vkPtr = uintptr(unsafe.Pointer(&expectedNodeVK[0]))
	}
	var h uint64
	r, _, _ := procBrokerConnect.Call(
		slicePtr(ab), uintptr(len(ab)),
		vkPtr,
		uintptr(unsafe.Pointer(&h)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &BrokerClient{handle: h}, nil
}

func (c *BrokerClient) ServerVersion() (string, error) {
	var out cantusBuffer
	r, _, _ := procBrokerServerVer.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&out)))
	if err := checkStatus(r); err != nil {
		return "", err
	}
	return string(takeAndFree(&out)), nil
}

func (c *BrokerClient) RegisterUser(opusID, octaveID [16]byte, username, password string, nowMs uint64) ([16]byte, *MasterKey, string, error) {
	ub, pb := []byte(username), []byte(password)
	var uid [16]byte
	var mk uint64
	var kitBuf cantusBuffer
	r, _, _ := procBrokerRegUser.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		uintptr(unsafe.Pointer(&octaveID[0])),
		slicePtr(ub), uintptr(len(ub)),
		slicePtr(pb), uintptr(len(pb)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&uid[0])),
		uintptr(unsafe.Pointer(&mk)),
		uintptr(unsafe.Pointer(&kitBuf)),
	)
	if err := checkStatus(r); err != nil {
		return uid, nil, "", err
	}
	return uid, &MasterKey{handle: mk}, string(takeAndFree(&kitBuf)), nil
}

func (c *BrokerClient) LoginPassword(opusID [16]byte, username, password string) ([]byte, *MasterKey, error) {
	ub, pb := []byte(username), []byte(password)
	var tokBuf cantusBuffer
	var mk uint64
	negOne := int64(-1)
	r, _, _ := procBrokerLoginPw.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&opusID[0])),
		slicePtr(ub), uintptr(len(ub)),
		slicePtr(pb), uintptr(len(pb)),
		uintptr(negOne),
		uintptr(unsafe.Pointer(&tokBuf)),
		uintptr(unsafe.Pointer(&mk)),
	)
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return takeAndFree(&tokBuf), &MasterKey{handle: mk}, nil
}

func (c *BrokerClient) Authenticate(token []byte) error {
	r, _, _ := procBrokerAuth.Call(
		uintptr(c.handle),
		slicePtr(token), uintptr(len(token)),
	)
	return checkStatus(r)
}

func (c *BrokerClient) Close() error {
	if c == nil || c.handle == 0 {
		return nil
	}
	h := c.handle
	c.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

type LocalIpcServer struct {
	handle     uint64
	Descriptor []byte
}

func StartLocalIpcUnlocked(mk *MasterKey, opusID, octaveID, userID [16]byte, nowMs, ttlMs uint64) (*LocalIpcServer, error) {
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
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &LocalIpcServer{
		handle:     h,
		Descriptor: takeAndFree(&descBuf),
	}, nil
}

func (s *LocalIpcServer) IssueAppDescriptor(appID string) ([]byte, error) {
	ab := []byte(appID)
	var descBuf cantusBuffer
	r, _, _ := procIpcIssueAppDesc.Call(
		uintptr(s.handle),
		slicePtr(ab), uintptr(len(ab)),
		uintptr(unsafe.Pointer(&descBuf)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return takeAndFree(&descBuf), nil
}

func (s *LocalIpcServer) Close() error {
	if s == nil || s.handle == 0 {
		return nil
	}
	h := s.handle
	s.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}

type LocalIpcClient struct{ handle uint64 }

func ConnectLocalIpc(descriptor []byte) (*LocalIpcClient, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}
	var h uint64
	r, _, _ := procIpcClientConnect.Call(
		slicePtr(descriptor), uintptr(len(descriptor)),
		uintptr(unsafe.Pointer(&h)),
	)
	if err := checkStatus(r); err != nil {
		return nil, err
	}
	return &LocalIpcClient{handle: h}, nil
}

func (c *LocalIpcClient) RequestAppKey(appID string, nowMs uint64) (*AppKey, []byte, error) {
	ab := []byte(appID)
	var akH uint64
	var tokBuf cantusBuffer
	r, _, _ := procIpcRequestAppKey.Call(
		uintptr(c.handle),
		slicePtr(ab), uintptr(len(ab)),
		uintptr(nowMs),
		uintptr(unsafe.Pointer(&akH)),
		uintptr(unsafe.Pointer(&tokBuf)),
	)
	if err := checkStatus(r); err != nil {
		return nil, nil, err
	}
	return &AppKey{handle: akH}, takeAndFree(&tokBuf), nil
}

func (c *LocalIpcClient) Lock() error {
	r, _, _ := procIpcClientLock.Call(uintptr(c.handle))
	return checkStatus(r)
}

func (c *LocalIpcClient) Close() error {
	if c == nil || c.handle == 0 {
		return nil
	}
	h := c.handle
	c.handle = 0
	r, _, _ := procHandleFree.Call(uintptr(h))
	return checkStatus(r)
}
