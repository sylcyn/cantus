//go:build linux || darwin

package cantus

/*
#cgo CFLAGS: -I${SRCDIR}/../../crates/cantus-ffi/include
#cgo LDFLAGS: -L${SRCDIR}/../../target/debug -L${SRCDIR}/../../target/release -lcantus_ffi
#include "cantus.h"
*/
import "C"

import (
	"fmt"
	"runtime"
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

var DefaultID = [16]byte{0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}

type Error struct {
	Status  Status
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("cantus error (%d): %s", e.Status, e.Message)
}

func cBytes(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

func takeAndFree(buf *C.CantusBuffer) []byte {
	defer C.cantus_buffer_free(buf)
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func checkStatus(raw C.int32_t) error {
	st := Status(raw)
	if st == StatusOK {
		return nil
	}
	var errBuf C.CantusBuffer
	msg := ""
	if C.cantus_last_error(&errBuf) == C.int32_t(StatusOK) {
		msg = string(takeAndFree(&errBuf))
	}
	return &Error{Status: st, Message: msg}
}

func ABIVersion() (uint32, error) {
	v := uint32(C.cantus_abi_version())
	if v != ExpectedABIVersion {
		return v, &Error{Status: StatusInvalidArgument, Message: fmt.Sprintf("ABI mismatch: got %d", v)}
	}
	return v, nil
}

func FourPartVersion() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var buf C.CantusBuffer
	if err := checkStatus(C.cantus_version_four_part(&buf)); err != nil {
		return "", err
	}
	return string(takeAndFree(&buf)), nil
}

func VersionInfoString() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var buf C.CantusBuffer
	if err := checkStatus(C.cantus_version_info_string(&buf)); err != nil {
		return "", err
	}
	return string(takeAndFree(&buf)), nil
}

type MasterKey struct{ handle uint64 }
type AppKey struct{ handle uint64 }
type PolicyEngine struct{ handle uint64 }
type StreamSession struct{ handle uint64 }
type ClefService struct{ handle uint64 }
type BlindRelay struct{ handle uint64 }
type CadenceEngine struct{ handle uint64 }

func freeHandle(h *uint64) error {
	if *h == 0 {
		return nil
	}
	raw := *h
	*h = 0
	return checkStatus(C.cantus_handle_free(C.uint64_t(raw)))
}

func GenerateMasterKey() (*MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var h C.uint64_t
	if err := checkStatus(C.cantus_master_key_generate(&h)); err != nil {
		return nil, err
	}
	return &MasterKey{handle: uint64(h)}, nil
}

func RecoverMasterKey(printableKit string, wrapped []byte) (*MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	kb := []byte(printableKit)
	defer clear(kb)
	var h C.uint64_t
	if err := checkStatus(C.cantus_recovery_kit_unwrap(cBytes(kb), C.size_t(len(kb)), cBytes(wrapped), C.size_t(len(wrapped)), &h)); err != nil {
		return nil, err
	}
	return &MasterKey{handle: uint64(h)}, nil
}

func (m *MasterKey) Close() error { return freeHandle(&m.handle) }

func (m *MasterKey) DeriveAppKey(opusID, octaveID [16]byte, appID string) (*AppKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ab := []byte(appID)
	var h C.uint64_t
	if err := checkStatus(C.cantus_master_key_derive_app_key(
		C.uint64_t(m.handle), cBytes(opusID[:]), cBytes(octaveID[:]), cBytes(ab), C.size_t(len(ab)), &h,
	)); err != nil {
		return nil, err
	}
	return &AppKey{handle: uint64(h)}, nil
}

func (m *MasterKey) CreateRecoveryKit() (string, []byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var kb, wb C.CantusBuffer
	if err := checkStatus(C.cantus_recovery_kit_create_and_wrap(C.uint64_t(m.handle), &kb, &wb)); err != nil {
		return "", nil, err
	}
	return string(takeAndFree(&kb)), takeAndFree(&wb), nil
}

func (a *AppKey) Close() error { return freeHandle(&a.handle) }

func (a *AppKey) Seal(opusID, octaveID, recordID [16]byte, version uint64, plaintext []byte, padding PaddingProfile) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var out C.CantusBuffer
	if err := checkStatus(C.cantus_vault_seal_for_app(
		C.uint64_t(a.handle), cBytes(opusID[:]), cBytes(octaveID[:]), cBytes(recordID[:]),
		C.uint64_t(version), cBytes(plaintext), C.size_t(len(plaintext)), C.uint8_t(padding), &out,
	)); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func (a *AppKey) Open(opusID, octaveID, recordID [16]byte, version uint64, envelope []byte) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var out C.CantusBuffer
	if err := checkStatus(C.cantus_vault_open_for_app(
		C.uint64_t(a.handle), cBytes(opusID[:]), cBytes(octaveID[:]), cBytes(recordID[:]),
		C.uint64_t(version), cBytes(envelope), C.size_t(len(envelope)), &out,
	)); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func NewPolicyEngine() (*PolicyEngine, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var h C.uint64_t
	if err := checkStatus(C.cantus_keysig_new(&h)); err != nil {
		return nil, err
	}
	return &PolicyEngine{handle: uint64(h)}, nil
}

func (p *PolicyEngine) Close() error { return freeHandle(&p.handle) }

func (p *PolicyEngine) AssignUserRole(userID [16]byte, role string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	rb := []byte(role)
	return checkStatus(C.cantus_keysig_assign_user_role(C.uint64_t(p.handle), cBytes(userID[:]), cBytes(rb), C.size_t(len(rb))))
}

func (p *PolicyEngine) RevokeUserRole(userID [16]byte, role string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	rb := []byte(role)
	return checkStatus(C.cantus_keysig_revoke_user_role(C.uint64_t(p.handle), cBytes(userID[:]), cBytes(rb), C.size_t(len(rb))))
}

func (p *PolicyEngine) AddRolePolicy(policyID string, allow bool, role, action, resourceType string, requireSameOctave bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid, rb, ab, rtb := []byte(policyID), []byte(role), []byte(action), []byte(resourceType)
	var a, s C.uint8_t
	if allow {
		a = 1
	}
	if requireSameOctave {
		s = 1
	}
	return checkStatus(C.cantus_keysig_add_role_policy(
		C.uint64_t(p.handle), cBytes(pid), C.size_t(len(pid)), a,
		cBytes(rb), C.size_t(len(rb)), cBytes(ab), C.size_t(len(ab)), cBytes(rtb), C.size_t(len(rtb)), s,
	))
}

func (p *PolicyEngine) Evaluate(userID, opusID, principalOctave [16]byte, action, resourceType, resourceID string, resourceOctave [16]byte) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ab, rtb, ridb := []byte(action), []byte(resourceType), []byte(resourceID)
	var out C.uint8_t
	if err := checkStatus(C.cantus_keysig_evaluate(
		C.uint64_t(p.handle), cBytes(userID[:]), cBytes(opusID[:]), cBytes(principalOctave[:]),
		cBytes(ab), C.size_t(len(ab)), cBytes(rtb), C.size_t(len(rtb)), cBytes(ridb), C.size_t(len(ridb)),
		cBytes(resourceOctave[:]), &out,
	)); err != nil {
		return false, err
	}
	return out != 0, nil
}

func CreateStreamPair(opusID, octaveID, groupID [16]byte) (*StreamSession, *StreamSession, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var h0, h1 C.uint64_t
	if err := checkStatus(C.cantus_stream_create_pair(cBytes(opusID[:]), cBytes(octaveID[:]), cBytes(groupID[:]), &h0, &h1)); err != nil {
		return nil, nil, err
	}
	return &StreamSession{handle: uint64(h0)}, &StreamSession{handle: uint64(h1)}, nil
}

func (s *StreamSession) Close() error { return freeHandle(&s.handle) }

func (s *StreamSession) Seal(plaintext []byte, padding PaddingProfile) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var out C.CantusBuffer
	if err := checkStatus(C.cantus_stream_seal(C.uint64_t(s.handle), cBytes(plaintext), C.size_t(len(plaintext)), C.uint8_t(padding), &out)); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func (s *StreamSession) Open(envelope []byte) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var out C.CantusBuffer
	if err := checkStatus(C.cantus_stream_open(C.uint64_t(s.handle), cBytes(envelope), C.size_t(len(envelope)), &out)); err != nil {
		return nil, err
	}
	return takeAndFree(&out), nil
}

func NewClefMemory(fastTestKdf bool) (*ClefService, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var f C.uint8_t
	if fastTestKdf {
		f = 1
	}
	var h C.uint64_t
	if err := checkStatus(C.cantus_clef_new_memory(f, &h)); err != nil {
		return nil, err
	}
	return &ClefService{handle: uint64(h)}, nil
}

func (c *ClefService) Close() error { return freeHandle(&c.handle) }

func (c *ClefService) RegisterUser(opusID, octaveID [16]byte, username, password string, nowMs uint64) ([16]byte, *MasterKey, string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var uid [16]byte
	var mk C.uint64_t
	var kitBuf C.CantusBuffer
	if err := checkStatus(C.cantus_clef_register_user(
		C.uint64_t(c.handle), cBytes(opusID[:]), cBytes(octaveID[:]),
		cBytes(ub), C.size_t(len(ub)), cBytes(pb), C.size_t(len(pb)),
		C.uint64_t(nowMs), cBytes(uid[:]), &mk, &kitBuf,
	)); err != nil {
		return uid, nil, "", err
	}
	return uid, &MasterKey{handle: uint64(mk)}, string(takeAndFree(&kitBuf)), nil
}

func (c *ClefService) LoginPassword(opusID [16]byte, username, password string, nowMs uint64) ([]byte, *MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var tokBuf C.CantusBuffer
	var mk C.uint64_t
	if err := checkStatus(C.cantus_clef_login_password(
		C.uint64_t(c.handle), cBytes(opusID[:]),
		cBytes(ub), C.size_t(len(ub)), cBytes(pb), C.size_t(len(pb)),
		C.int64_t(-1), C.uint64_t(nowMs), &tokBuf, &mk,
	)); err != nil {
		return nil, nil, err
	}
	return takeAndFree(&tokBuf), &MasterKey{handle: uint64(mk)}, nil
}

func (c *ClefService) VerifyToken(token []byte, nowMs uint64) ([16]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var uid [16]byte
	err := checkStatus(C.cantus_clef_verify_token(C.uint64_t(c.handle), cBytes(token), C.size_t(len(token)), C.uint64_t(nowMs), cBytes(uid[:])))
	return uid, err
}

func NewBlindRelay() (*BlindRelay, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var h C.uint64_t
	if err := checkStatus(C.cantus_cadence_relay_new(&h)); err != nil {
		return nil, err
	}
	return &BlindRelay{handle: uint64(h)}, nil
}

func (b *BlindRelay) Close() error { return freeHandle(&b.handle) }

func NewCadenceMemory(opusID, octaveID, deviceID [16]byte, nowMs uint64) (*CadenceEngine, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var h C.uint64_t
	if err := checkStatus(C.cantus_cadence_new_memory(cBytes(opusID[:]), cBytes(octaveID[:]), cBytes(deviceID[:]), C.uint64_t(nowMs), &h)); err != nil {
		return nil, err
	}
	return &CadenceEngine{handle: uint64(h)}, nil
}

func (e *CadenceEngine) Close() error { return freeHandle(&e.handle) }

func (e *CadenceEngine) SetTextField(ak *AppKey, recID [16]byte, col, field, val string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cb, fb, vb := []byte(col), []byte(field), []byte(val)
	return checkStatus(C.cantus_cadence_set_text_field(
		C.uint64_t(e.handle), C.uint64_t(ak.handle), cBytes(recID[:]),
		cBytes(cb), C.size_t(len(cb)), cBytes(fb), C.size_t(len(fb)), cBytes(vb), C.size_t(len(vb)), C.uint64_t(nowMs),
	))
}

func (e *CadenceEngine) GetTextField(ak *AppKey, recID [16]byte, field string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fb := []byte(field)
	var out C.CantusBuffer
	if err := checkStatus(C.cantus_cadence_get_text_field(
		C.uint64_t(e.handle), C.uint64_t(ak.handle), cBytes(recID[:]), cBytes(fb), C.size_t(len(fb)), &out,
	)); err != nil {
		return "", err
	}
	return string(takeAndFree(&out)), nil
}

func (e *CadenceEngine) InsertCollabText(ak *AppKey, recID [16]byte, col, field string, pos uint, text string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cb, fb, tb := []byte(col), []byte(field), []byte(text)
	return checkStatus(C.cantus_cadence_insert_collab_text(
		C.uint64_t(e.handle), C.uint64_t(ak.handle), cBytes(recID[:]),
		cBytes(cb), C.size_t(len(cb)), cBytes(fb), C.size_t(len(fb)),
		C.size_t(pos), cBytes(tb), C.size_t(len(tb)), C.uint64_t(nowMs),
	))
}

func (e *CadenceEngine) SoftDelete(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cb := []byte(col)
	return checkStatus(C.cantus_cadence_soft_delete(C.uint64_t(e.handle), C.uint64_t(ak.handle), cBytes(recID[:]), cBytes(cb), C.size_t(len(cb)), C.uint64_t(nowMs)))
}

func (e *CadenceEngine) Restore(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cb := []byte(col)
	return checkStatus(C.cantus_cadence_restore(C.uint64_t(e.handle), C.uint64_t(ak.handle), cBytes(recID[:]), cBytes(cb), C.size_t(len(cb)), C.uint64_t(nowMs)))
}

func (e *CadenceEngine) Shred(ak *AppKey, recID [16]byte, col string, nowMs uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cb := []byte(col)
	return checkStatus(C.cantus_cadence_shred(C.uint64_t(e.handle), C.uint64_t(ak.handle), cBytes(recID[:]), cBytes(cb), C.size_t(len(cb)), C.uint64_t(nowMs)))
}

func (e *CadenceEngine) RecordStatus(ak *AppKey, recID [16]byte) (uint8, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var st C.uint8_t
	err := checkStatus(C.cantus_cadence_record_status(C.uint64_t(e.handle), C.uint64_t(ak.handle), cBytes(recID[:]), &st))
	return uint8(st), err
}

func (e *CadenceEngine) SyncWith(relay *BlindRelay, cursor string, ak *AppKey, nowMs uint64) (uint64, uint64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cb := []byte(cursor)
	var pushed, applied C.uint64_t
	err := checkStatus(C.cantus_cadence_sync_with_relay(
		C.uint64_t(e.handle), C.uint64_t(relay.handle), cBytes(cb), C.size_t(len(cb)),
		C.uint64_t(ak.handle), C.uint64_t(nowMs), &pushed, &applied,
	))
	return uint64(pushed), uint64(applied), err
}

func (e *CadenceEngine) SyncWithBroker(client *BrokerClient, cursor string, ak *AppKey, nowMs uint64) (uint64, uint64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cb := []byte(cursor)
	var pushed, applied C.uint64_t
	err := checkStatus(C.cantus_cadence_sync_with_broker(
		C.uint64_t(e.handle), C.uint64_t(client.handle), cBytes(cb), C.size_t(len(cb)),
		C.uint64_t(ak.handle), C.uint64_t(nowMs), &pushed, &applied,
	))
	return uint64(pushed), uint64(applied), err
}

type BrokerServer struct {
	handle           uint64
	LocalAddr        string
	NodeVerifyingKey [32]byte
}

func StartBrokerInMemory(bindAddr string) (*BrokerServer, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	bb := []byte(bindAddr)
	var h C.uint64_t
	var addrBuf C.CantusBuffer
	var vk [32]byte
	if err := checkStatus(C.cantus_broker_start_in_memory(
		cBytes(bb), C.size_t(len(bb)), &h, &addrBuf, cBytes(vk[:]),
	)); err != nil {
		return nil, err
	}
	return &BrokerServer{
		handle:           uint64(h),
		LocalAddr:        string(takeAndFree(&addrBuf)),
		NodeVerifyingKey: vk,
	}, nil
}

func (s *BrokerServer) Close() error { return freeHandle(&s.handle) }

type BrokerClient struct{ handle uint64 }

func ConnectBroker(addr string, expectedNodeVK [32]byte) (*BrokerClient, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ab := []byte(addr)
	var h C.uint64_t
	if err := checkStatus(C.cantus_broker_connect(cBytes(ab), C.size_t(len(ab)), cBytes(expectedNodeVK[:]), &h)); err != nil {
		return nil, err
	}
	return &BrokerClient{handle: uint64(h)}, nil
}

func (c *BrokerClient) ServerVersion() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var out C.CantusBuffer
	if err := checkStatus(C.cantus_broker_client_server_version(C.uint64_t(c.handle), &out)); err != nil {
		return "", err
	}
	return string(takeAndFree(&out)), nil
}

func (c *BrokerClient) RegisterUser(opusID, octaveID [16]byte, username, password string, nowMs uint64) ([16]byte, *MasterKey, string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var uid [16]byte
	var mk C.uint64_t
	var kitBuf C.CantusBuffer
	if err := checkStatus(C.cantus_broker_client_register_user(
		C.uint64_t(c.handle), cBytes(opusID[:]), cBytes(octaveID[:]),
		cBytes(ub), C.size_t(len(ub)), cBytes(pb), C.size_t(len(pb)),
		C.uint64_t(nowMs), cBytes(uid[:]), &mk, &kitBuf,
	)); err != nil {
		return uid, nil, "", err
	}
	return uid, &MasterKey{handle: uint64(mk)}, string(takeAndFree(&kitBuf)), nil
}

func (c *BrokerClient) LoginPassword(opusID [16]byte, username, password string) ([]byte, *MasterKey, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ub, pb := []byte(username), []byte(password)
	defer clear(pb)
	var tokBuf C.CantusBuffer
	var mk C.uint64_t
	if err := checkStatus(C.cantus_broker_client_login_password(
		C.uint64_t(c.handle), cBytes(opusID[:]),
		cBytes(ub), C.size_t(len(ub)), cBytes(pb), C.size_t(len(pb)),
		C.int64_t(-1), &tokBuf, &mk,
	)); err != nil {
		return nil, nil, err
	}
	return takeAndFree(&tokBuf), &MasterKey{handle: uint64(mk)}, nil
}

func (c *BrokerClient) Authenticate(token []byte) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return checkStatus(C.cantus_broker_client_authenticate(
		C.uint64_t(c.handle), cBytes(token), C.size_t(len(token)),
	))
}

func (c *BrokerClient) Close() error { return freeHandle(&c.handle) }

type LocalIpcServer struct {
	handle         uint64
	controllerDesc []byte
}

func StartLocalIpcUnlocked(mk *MasterKey, opusID, octaveID, userID [16]byte, nowMs, ttlMs uint64) (*LocalIpcServer, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var h C.uint64_t
	var descBuf C.CantusBuffer
	if err := checkStatus(C.cantus_ipc_server_start_unlocked(
		C.uint64_t(mk.handle), cBytes(opusID[:]), cBytes(octaveID[:]), cBytes(userID[:]),
		C.uint64_t(nowMs), C.uint64_t(ttlMs), &h, &descBuf,
	)); err != nil {
		return nil, err
	}
	return &LocalIpcServer{
		handle:         uint64(h),
		controllerDesc: takeAndFree(&descBuf),
	}, nil
}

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
	ab := []byte(appID)
	var descBuf C.CantusBuffer
	if err := checkStatus(C.cantus_ipc_server_issue_app_descriptor(
		C.uint64_t(s.handle), cBytes(ab), C.size_t(len(ab)), &descBuf,
	)); err != nil {
		return nil, err
	}
	return takeAndFree(&descBuf), nil
}

func (s *LocalIpcServer) RevokeAppToken(appID string) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ab := []byte(appID)
	var revoked C.uint8_t
	if err := checkStatus(C.cantus_ipc_server_revoke_app_token(
		C.uint64_t(s.handle), cBytes(ab), C.size_t(len(ab)), &revoked,
	)); err != nil {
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
	return freeHandle(&s.handle)
}

type LocalIpcClient struct{ handle uint64 }

func ConnectLocalIpc(descriptor []byte) (*LocalIpcClient, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var h C.uint64_t
	if err := checkStatus(C.cantus_ipc_client_connect(cBytes(descriptor), C.size_t(len(descriptor)), &h)); err != nil {
		return nil, err
	}
	return &LocalIpcClient{handle: uint64(h)}, nil
}

func (c *LocalIpcClient) RequestAppKey(appID string, nowMs uint64) (*AppKey, []byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ab := []byte(appID)
	var akH C.uint64_t
	var tokBuf C.CantusBuffer
	if err := checkStatus(C.cantus_ipc_client_request_app_key(
		C.uint64_t(c.handle), cBytes(ab), C.size_t(len(ab)), C.uint64_t(nowMs), &akH, &tokBuf,
	)); err != nil {
		return nil, nil, err
	}
	return &AppKey{handle: uint64(akH)}, takeAndFree(&tokBuf), nil
}

func (c *LocalIpcClient) Lock() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return checkStatus(C.cantus_ipc_client_lock(C.uint64_t(c.handle)))
}

func (c *LocalIpcClient) Close() error { return freeHandle(&c.handle) }
