package cantus

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func fill16(b byte) [16]byte {
	var out [16]byte
	for i := range out {
		out[i] = b
	}
	return out
}

func TestCantusFfiEndToEnd(t *testing.T) {
	abi, err := ABIVersion()
	if err != nil || abi != 1 {
		t.Fatalf("unexpected ABI version %d, err=%v", abi, err)
	}
	fourPart, err := FourPartVersion()
	if err != nil || len(strings.Split(fourPart, ".")) != 4 {
		t.Fatalf("expected 4-part version, got %q err=%v", fourPart, err)
	}

	opus := fill16(0x01)
	octHome := fill16(0x10)
	octWork := fill16(0x20)
	rec := fill16(0xaa)
	alice := fill16(0x55)

	umk, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	defer umk.Close()

	todoKey, err := umk.DeriveAppKey(opus, octHome, "todo")
	if err != nil {
		t.Fatal(err)
	}
	defer todoKey.Close()

	contactsKey, err := umk.DeriveAppKey(opus, octHome, "contacts")
	if err != nil {
		t.Fatal(err)
	}
	defer contactsKey.Close()

	plaintext := []byte("renew passport")
	env, err := todoKey.Seal(opus, octHome, rec, 1, plaintext, PaddingBucket4K)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := todoKey.Open(opus, octHome, rec, 1, env)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open mismatch: got %q err=%v", opened, err)
	}

	// Cross-app isolation
	_, err = contactsKey.Open(opus, octHome, rec, 1, env)
	var ce *Error
	if !errors.As(err, &ce) || ce.Status != StatusNotFound {
		t.Fatalf("expected StatusNotFound on cross-app open, got %v", err)
	}

	// Version rollback AAD defense
	_, err = todoKey.Open(opus, octHome, rec, 2, env)
	if !errors.As(err, &ce) || ce.Status != StatusDecryptionFailed {
		t.Fatalf("expected StatusDecryptionFailed on rollback, got %v", err)
	}

	// Recovery kit unwrap
	printable, wrapped, err := umk.CreateRecoveryKit()
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := RecoverMasterKey(printable, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()

	recoveredTodo, err := recovered.DeriveAppKey(opus, octHome, "todo")
	if err != nil {
		t.Fatal(err)
	}
	defer recoveredTodo.Close()
	if pt2, err := recoveredTodo.Open(opus, octHome, rec, 1, env); err != nil || !bytes.Equal(pt2, plaintext) {
		t.Fatalf("recovered key open failed: %v", err)
	}

	// Keysig RBAC / ABAC / Explicit-Deny
	eng, err := NewPolicyEngine()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	if err := eng.AssignUserRole(alice, "editor"); err != nil {
		t.Fatal(err)
	}
	if err := eng.AddRolePolicy("allow-docs", true, "editor", "docs:*", "document", true); err != nil {
		t.Fatal(err)
	}
	ok, err := eng.Evaluate(alice, opus, octHome, "docs:write", "document", "d1", octHome)
	if err != nil || !ok {
		t.Fatalf("expected allow, got %v err=%v", ok, err)
	}
	ok, err = eng.Evaluate(alice, opus, octHome, "docs:write", "document", "d1", octWork)
	if err != nil || ok {
		t.Fatalf("expected cross-octave deny, got %v err=%v", ok, err)
	}
	if err := eng.AddRolePolicy("deny-delete", false, "editor", "docs:delete", "document", false); err != nil {
		t.Fatal(err)
	}
	ok, err = eng.Evaluate(alice, opus, octHome, "docs:delete", "document", "d1", octHome)
	if err != nil || ok {
		t.Fatalf("expected explicit deny, got %v err=%v", ok, err)
	}
	if err := eng.RevokeUserRole(alice, "editor"); err != nil {
		t.Fatal(err)
	}
	ok, err = eng.Evaluate(alice, opus, octHome, "docs:write", "document", "d1", octHome)
	if err != nil || ok {
		t.Fatalf("expected deny after role revocation, got %v err=%v", ok, err)
	}

	// Fermata Stream (0x02) Hybrid PQ ratchet + out-of-order + replay rejection
	s0, s1, err := CreateStreamPair(opus, octHome, fill16(0x33))
	if err != nil {
		t.Fatal(err)
	}
	defer s0.Close()
	defer s1.Close()

	m0, err := s0.Seal([]byte("go-0"), PaddingBucket256)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := s0.Seal([]byte("go-1"), PaddingBucket256)
	if err != nil {
		t.Fatal(err)
	}
	if p1, err := s1.Open(m1); err != nil || string(p1) != "go-1" {
		t.Fatalf("out-of-order 1 failed: %q %v", p1, err)
	}
	if p0, err := s1.Open(m0); err != nil || string(p0) != "go-0" {
		t.Fatalf("out-of-order 0 failed: %q %v", p0, err)
	}
	if _, err := s1.Open(m1); !errors.As(err, &ce) || ce.Status != StatusDecryptionFailed {
		t.Fatalf("expected StatusDecryptionFailed on replay, got %v", err)
	}

	// Clef ZK identity + Cadence CRDT sync + Trash/Shred lifecycle
	const t0 uint64 = 1_766_000_000_000
	if _, err := NewClefMemory(true); !errors.As(err, &ce) || ce.Status != StatusInvalidArgument {
		t.Fatalf("expected production FFI to reject fastTestKdf=true, got %v", err)
	}
	clef, err := NewClefMemory(false)
	if err != nil {
		t.Fatal(err)
	}
	defer clef.Close()

	uid, regMk, _, err := clef.RegisterUser(DefaultID, DefaultID, "go_alice", "Strong!Pass99#Go", t0)
	if err != nil {
		t.Fatal(err)
	}
	defer regMk.Close()

	tok, loginMk, err := clef.LoginPassword(DefaultID, "go_alice", "Strong!Pass99#Go", t0+50)
	if err != nil {
		t.Fatal(err)
	}
	defer loginMk.Close()

	verifiedUid, err := clef.VerifyToken(tok, t0+80)
	if err != nil || verifiedUid != uid {
		t.Fatalf("token verify failed: %v", err)
	}

	ak, err := loginMk.DeriveAppKey(DefaultID, DefaultID, "notes")
	if err != nil {
		t.Fatal(err)
	}
	defer ak.Close()

	relay, err := NewBlindRelay()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	c1, err := NewCadenceMemory(DefaultID, DefaultID, fill16(0x01), t0)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	c2, err := NewCadenceMemory(DefaultID, DefaultID, fill16(0x02), t0)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	if err := c1.SetTextField(ak, rec, "notes", "title", "Go Note", t0+100); err != nil {
		t.Fatal(err)
	}
	if err := c1.InsertCollabText(ak, rec, "notes", "body", 0, "Hi ", t0+110); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c1.SyncWith(relay, "c1", ak, t0+120); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c2.SyncWith(relay, "c2", ak, t0+130); err != nil {
		t.Fatal(err)
	}
	if err := c2.InsertCollabText(ak, rec, "notes", "body", 3, "Go!", t0+140); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c2.SyncWith(relay, "c2", ak, t0+150); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c1.SyncWith(relay, "c1", ak, t0+160); err != nil {
		t.Fatal(err)
	}
	if got, err := c1.GetTextField(ak, rec, "title"); err != nil || got != "Go Note" {
		t.Fatalf("field sync mismatch: %q %v", got, err)
	}
	if got, err := c1.GetTextField(ak, rec, "body"); err != nil || got != "Hi Go!" {
		t.Fatalf("collab sync mismatch: %q %v", got, err)
	}
	if err := c1.SoftDelete(ak, rec, "notes", t0+170); err != nil {
		t.Fatal(err)
	}
	if st, err := c1.RecordStatus(ak, rec); err != nil || st != 2 {
		t.Fatalf("expected Trashed (2), got %d %v", st, err)
	}
	if err := c1.Restore(ak, rec, "notes", t0+180); err != nil {
		t.Fatal(err)
	}
	if st, err := c1.RecordStatus(ak, rec); err != nil || st != 1 {
		t.Fatalf("expected Active (1), got %d %v", st, err)
	}
	if err := c1.Shred(ak, rec, "notes", t0+190); err != nil {
		t.Fatal(err)
	}
	if st, err := c1.RecordStatus(ak, rec); err != nil || st != 3 {
		t.Fatalf("expected Shredded (3), got %d %v", st, err)
	}

	// Live encrypted TCP EchoServer + pinned EchoClient + OPAQUE auth + Cadence TCP sync
	srv, err := StartEchoInMemory("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	vk := srv.NodeVerifyingKey
	bcli, err := ConnectEcho(srv.LocalAddr, vk)
	if err != nil {
		t.Fatal(err)
	}
	defer bcli.Close()
	bcliB, err := ConnectEcho(srv.LocalAddr, vk)
	if err != nil {
		t.Fatal(err)
	}
	defer bcliB.Close()

	if ver, err := bcli.ServerVersion(); err != nil || ver != fourPart {
		t.Fatalf("broker version mismatch: %q vs %q err=%v", ver, fourPart, err)
	}

	tcpRec := fill16(0xbc)
	ta, err := NewCadenceMemory(DefaultID, DefaultID, fill16(0x01), t0)
	if err != nil {
		t.Fatal(err)
	}
	defer ta.Close()
	tb, err := NewCadenceMemory(DefaultID, DefaultID, fill16(0x02), t0)
	if err != nil {
		t.Fatal(err)
	}
	defer tb.Close()

	if err := ta.SetTextField(ak, tcpRec, "notes", "title", "Go TCP Sync", t0+210); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ta.SyncWithEcho(bcli, "go-a", ak, t0+215); err == nil {
		t.Fatal("expected unauthenticated broker sync to fail closed")
	}

	_, bRegMk, _, err := bcli.RegisterUser(DefaultID, DefaultID, "go_tcp_alice", "Strong!Pass99#Broker", t0)
	if err != nil {
		t.Fatal(err)
	}
	defer bRegMk.Close()
	bTok, bLoginMk, err := bcli.LoginPassword(DefaultID, "go_tcp_alice", "Strong!Pass99#Broker")
	if err != nil {
		t.Fatal(err)
	}
	defer bLoginMk.Close()
	if err := bcliB.Authenticate(bTok); err != nil {
		t.Fatal(err)
	}

	if pushed, _, err := ta.SyncWithEcho(bcli, "go-a", ak, t0+220); err != nil || pushed != 1 {
		t.Fatalf("tcp push failed: pushed=%d err=%v", pushed, err)
	}
	if _, applied, err := tb.SyncWithEcho(bcliB, "go-b", ak, t0+230); err != nil || applied != 1 {
		t.Fatalf("tcp pull failed: applied=%d err=%v", applied, err)
	}
	if got, err := tb.GetTextField(ak, tcpRec, "title"); err != nil || got != "Go TCP Sync" {
		t.Fatalf("tcp synced title mismatch: %q err=%v", got, err)
	}

	// A second user joins the existing Octave only with a single-use invite.
	if _, _, _, err := bcliB.RegisterUser(DefaultID, DefaultID, "go_tcp_bob", "Strong!Pass99#Bob", t0+240); err == nil {
		t.Fatal("joining an existing Octave without an invite must be rejected")
	}
	invite, err := srv.IssueRegistrationInvite(DefaultID, DefaultID, 60_000)
	if err != nil {
		t.Fatal(err)
	}
	_, bobMk, _, err := bcliB.RegisterUserWithInvite(DefaultID, DefaultID, "go_tcp_bob", "Strong!Pass99#Bob", &invite, t0+240)
	if err != nil {
		t.Fatal(err)
	}
	defer bobMk.Close()
	if _, _, _, err := bcliB.RegisterUserWithInvite(DefaultID, DefaultID, "go_tcp_carol", "Strong!Pass99#Bob", &invite, t0+240); err == nil {
		t.Fatal("a registration invite must be single-use")
	}

	// Mode 2 cross-process LocalIpcServer / LocalIpcClient per-app isolation + Lock
	ipcSrv, err := StartLocalIpcUnlocked(umk, opus, octHome, alice, t0, 60_000)
	if err != nil {
		t.Fatal(err)
	}
	defer ipcSrv.Close()

	ctrlDesc, err := ipcSrv.TakeControllerDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ctrlDesc)
	if _, err := ipcSrv.TakeControllerDescriptor(); err == nil {
		t.Fatal("expected second TakeControllerDescriptor to fail after one-shot consumption")
	}
	todoDesc, err := ipcSrv.IssueAppDescriptor("todo")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(todoDesc)
	contactsDesc, err := ipcSrv.IssueAppDescriptor("contacts")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(contactsDesc)

	ipcCtrl, err := ConnectLocalIpc(ctrlDesc)
	if err != nil {
		t.Fatal(err)
	}
	defer ipcCtrl.Close()
	ipcTodoCli, err := ConnectLocalIpc(todoDesc)
	if err != nil {
		t.Fatal(err)
	}
	defer ipcTodoCli.Close()
	ipcContactsCli, err := ConnectLocalIpc(contactsDesc)
	if err != nil {
		t.Fatal(err)
	}
	defer ipcContactsCli.Close()

	if _, _, err := ipcCtrl.RequestAppKey("todo", t0+50); !errors.As(err, &ce) || ce.Status != StatusDecryptionFailed {
		t.Fatalf("expected controller app grant rejection, got %v", err)
	}
	if _, _, err := ipcTodoCli.RequestAppKey("contacts", t0+50); !errors.As(err, &ce) || ce.Status != StatusDecryptionFailed {
		t.Fatalf("expected cross-app IPC grant rejection, got %v", err)
	}
	if err := ipcTodoCli.Lock(); !errors.As(err, &ce) || ce.Status != StatusDecryptionFailed {
		t.Fatalf("expected app-scoped IPC lock rejection, got %v", err)
	}

	ipcTodo, tok1, err := ipcTodoCli.RequestAppKey("todo", t0+50)
	if err != nil || len(tok1) == 0 {
		t.Fatalf("ipc todo key failed: %v", err)
	}
	defer ipcTodo.Close()

	ipcContacts, tok2, err := ipcContactsCli.RequestAppKey("contacts", t0+50)
	if err != nil || len(tok2) == 0 {
		t.Fatalf("ipc contacts key failed: %v", err)
	}
	defer ipcContacts.Close()

	if ptIpc, err := ipcTodo.Open(opus, octHome, rec, 1, env); err != nil || !bytes.Equal(ptIpc, plaintext) {
		t.Fatalf("ipc todo open mismatch: %q err=%v", ptIpc, err)
	}
	if _, err := ipcContacts.Open(opus, octHome, rec, 1, env); !errors.As(err, &ce) || ce.Status != StatusNotFound {
		t.Fatalf("expected StatusNotFound for ipc contacts key, got %v", err)
	}
	if revoked, err := ipcSrv.RevokeAppToken("contacts"); err != nil || !revoked {
		t.Fatalf("expected RevokeAppToken(contacts) to return true, got %v err=%v", revoked, err)
	}
	if _, _, err := ipcContactsCli.RequestAppKey("contacts", t0+70); !errors.As(err, &ce) || ce.Status != StatusDecryptionFailed {
		t.Fatalf("expected StatusDecryptionFailed after RevokeAppToken, got %v", err)
	}
	if err := ipcCtrl.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ipcTodoCli.RequestAppKey("todo", t0+90); !errors.As(err, &ce) || ce.Status != StatusDecryptionFailed {
		t.Fatalf("expected StatusDecryptionFailed after ipc lock, got %v", err)
	}
}
