package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"

	"golang.org/x/crypto/hkdf"
)

func TestDeriveMachineFileKey_SameInputsProduceSameKey(t *testing.T) {
	a, err := DeriveMachineFileKey("lk", "fp")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	b, err := DeriveMachineFileKey("lk", "fp")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	if a != b {
		t.Fatalf("a = %x, b = %x, want equal (reproducible for fixed inputs)", a, b)
	}
}

func TestDeriveMachineFileKey_DifferentLicenseKeyProducesDifferentKey(t *testing.T) {
	a, err := DeriveMachineFileKey("key-a", "fp")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	b, err := DeriveMachineFileKey("key-b", "fp")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	if a == b {
		t.Fatal("different license keys produced the same derived key")
	}
}

func TestDeriveMachineFileKey_DifferentFingerprintProducesDifferentKey(t *testing.T) {
	a, err := DeriveMachineFileKey("lk", "fp-a")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	b, err := DeriveMachineFileKey("lk", "fp-b")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	if a == b {
		t.Fatal("different fingerprints produced the same derived key")
	}
}

// TestDeriveMachineFileKey_PrefixCollisionInputsProduceDifferentKeys
// proves HKDF binds license key and fingerprint independently via the
// info parameter rather than via naive concatenation: "ab"+"cdef" and
// "abc"+"def" concatenate to the same bytes ("abcdef"), but must not
// derive the same key — matching the server's own test of this property.
func TestDeriveMachineFileKey_PrefixCollisionInputsProduceDifferentKeys(t *testing.T) {
	a, err := DeriveMachineFileKey("ab", "cdef")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	b, err := DeriveMachineFileKey("abc", "def")
	if err != nil {
		t.Fatalf("DeriveMachineFileKey() error = %v", err)
	}
	if a == b {
		t.Fatal("prefix-collision inputs produced the same derived key — HKDF must prevent this")
	}
}

// TestDeriveMachineFileKey_RFC5869StyleVector exercises the underlying
// golang.org/x/crypto/hkdf primitive directly against RFC 5869 §A.1 (Test
// Case 1: SHA-256, 22-byte IKM, 13-byte salt, 10-byte info, 42-byte OKM),
// confirming this module's HKDF dependency itself produces the
// standard-compliant output our DeriveMachineFileKey wrapper builds on.
func TestDeriveMachineFileKey_RFC5869StyleVector(t *testing.T) {
	ikm := mustHexDecode(t, "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt := mustHexDecode(t, "000102030405060708090a0b0c")
	info := mustHexDecode(t, "f0f1f2f3f4f5f6f7f8f9")
	wantOKM := mustHexDecode(t, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

	reader := hkdf.New(sha256.New, ikm, salt, info)
	got := make([]byte, len(wantOKM))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("read OKM: %v", err)
	}
	if string(got) != string(wantOKM) {
		t.Fatalf("OKM = %x, want %x", got, wantOKM)
	}
}

func mustHexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q) error = %v", s, err)
	}
	return b
}

func TestDeriveOfflineStateKey_MatchesAnIndependentHKDF(t *testing.T) {
	got, err := DeriveOfflineStateKey("lk", "acct", "prod", "fp")
	if err != nil {
		t.Fatalf("DeriveOfflineStateKey() error = %v", err)
	}
	var want [32]byte
	r := hkdf.New(sha256.New, []byte("lk"), []byte("tamga:offline-state-v1"), []byte("acct\x00prod\x00fp"))
	if _, err := io.ReadFull(r, want[:]); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestDeriveOfflineStateKey_EveryInputChangesTheKey(t *testing.T) {
	base, _ := DeriveOfflineStateKey("lk", "acct", "prod", "fp")
	for name, args := range map[string][4]string{
		"licence key": {"lk2", "acct", "prod", "fp"},
		"account":     {"lk", "acct2", "prod", "fp"},
		"product":     {"lk", "acct", "prod2", "fp"},
		"fingerprint": {"lk", "acct", "prod", "fp2"},
		"separator":   {"lk", "acct\x00prod", "", "fp"},
	} {
		got, err := DeriveOfflineStateKey(args[0], args[1], args[2], args[3])
		if err != nil {
			t.Fatal(err)
		}
		if got == base {
			t.Errorf("changing the %s did not change the key", name)
		}
	}
}
