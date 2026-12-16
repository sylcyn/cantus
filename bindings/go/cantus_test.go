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
}
