package tamgatest_test

import (
	"fmt"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

// An application test signs its own licence file with a throwaway key and
// checks that its licensing code accepts it, with no server involved.
func Example() {
	key, err := tamgatest.GenerateKey()
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	pem, err := key.EncryptedLicenseFile(tamgatest.LicenseSpec{
		Key:          "MY-TEST-LICENSE-KEY",
		Entitlements: []string{"export", "analytics"},
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	// This is the code under test: parse the file and verify it against the
	// account's public key (here, the test key's).
	file, err := tamga.ParseLicenseFile(pem)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	payload, err := file.Verify(key.PublicKey(), "MY-TEST-LICENSE-KEY")
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(payload.Data.Attributes.Entitlements)
	// Output: [analytics export]
}

// A key set with a retired key reproduces an account that has rotated its
// signing key: files signed by either key verify.
func ExampleKeySet() {
	oldKey, _ := tamgatest.GenerateKey()
	newKey, _ := tamgatest.GenerateKey()
	keys, err := tamgatest.KeySet(newKey, oldKey)
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	pem, _ := oldKey.LicenseFile(tamgatest.LicenseSpec{})
	file, _ := tamga.ParseLicenseFile(pem)
	verified, err := file.VerifyWithKeySet(keys, "")
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println("verified under a retired key:", verified.Key.IsRetired())
	// Output: verified under a retired key: true
}

// A fixed seed gives the same key on every run, so its public key can be a
// constant in a fixture.
func ExampleKeyFromSeed() {
	seed := make([]byte, tamgatest.SeedSize) // all zero: a test constant, never a secret
	a, _ := tamgatest.KeyFromSeed(seed)
	b, _ := tamgatest.KeyFromSeed(seed)
	fmt.Println(a.KeyID() == b.KeyID(), len(a.SPKI()))
	// Output: true 2614
}
