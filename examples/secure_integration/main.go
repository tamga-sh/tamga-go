// Command secure_integration is the minimal correct integration of the
// licensing checks: a product-pinned client that verifies signed replies, and
// offline files verified against keys compiled into the build.
//
// Run:
//
//	go run ./examples/secure_integration \
//	  -account acct-123 -key LICENSE-KEY -product <product-uuid> \
//	  -fingerprint this-machine-fingerprint \
//	  -signing-keys <base64-ml-dsa-87-pubkey>[,<older-pubkey>...] \
//	  -license-file app.lic -machine-file app.machine
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	var (
		accountID   = flag.String("account", "", "Tamga account ID (required)")
		key         = flag.String("key", "", "license key (required)")
		productID   = flag.String("product", "", "the product this build serves (required)")
		fingerprint = flag.String("fingerprint", "", "this machine's fingerprint (required)")
		signingKeys = flag.String("signing-keys", "", "comma-separated base64 SPKI DER ML-DSA-87 public keys, current and retired (required)")
		licenseFile = flag.String("license-file", "", "path of the .lic file (required)")
		machineFile = flag.String("machine-file", "", "path of the .machine file (required)")
		baseURL     = flag.String("base-url", "", "override the API base URL")
	)
	flag.Parse()
	if *accountID == "" || *key == "" || *productID == "" || *fingerprint == "" ||
		*signingKeys == "" || *licenseFile == "" || *machineFile == "" {
		log.Fatal("usage: secure_integration -account … -key … -product … -fingerprint … -signing-keys … -license-file … -machine-file …")
	}

	// 1. The trust anchor: public keys compiled into (here: passed to) the
	//    build. Never fetch this set at runtime and never merge fetched keys
	//    into it — whoever controls the connection would choose what verifies.
	keys, err := tamga.NewSigningKeySetFromPublicKeys(strings.Split(*signingKeys, ",")...)
	if err != nil {
		log.Fatalf("signing keys: %v", err)
	}

	// 2. A product-pinned client whose validation replies must be signed.
	opts := []tamga.Option{
		tamga.WithLicenseKey(*key),
		tamga.WithProductID(*productID),
		tamga.WithResponseSigning(keys, true),
	}
	if *baseURL != "" {
		opts = append(opts, tamga.WithBaseURL(*baseURL))
	}
	client, err := tamga.New(*accountID, opts...)
	if err != nil {
		log.Fatalf("tamga.New: %v", err)
	}

	ctx := context.Background()
	scope := &tamga.Scope{Fingerprint: &[]string{*fingerprint}[0]}
	license, meta, err := client.ValidateByKeyWithScope(ctx, *key, scope)
	if err != nil {
		log.Fatalf("validate: %v", err) // includes a failed or missing signature
	}
	// A nil error is not a valid license: the verdict is in meta.
	if !meta.IsValid() {
		log.Fatalf("license is not valid: %s (%s)", meta.Code, meta.Detail)
	}
	fmt.Printf("online: license %s is valid\n", license.ID)

	// 3. Offline: verify the licence file and its machine file together.
	licPEM, err := os.ReadFile(*licenseFile)
	if err != nil {
		log.Fatal(err)
	}
	machPEM, err := os.ReadFile(*machineFile)
	if err != nil {
		log.Fatal(err)
	}
	pair, err := tamga.VerifyLicenseAndMachine(string(licPEM), string(machPEM), *key, *fingerprint, keys,
		tamga.WithExpectedProductID(*productID), // an account's keys sign ALL its products
		tamga.WithRequireEncrypted(),            // a plain file copies to any machine
		tamga.WithRequireExpiry(),               // a file with no exp never ends
		tamga.WithRequiredEntitlements("export"),
		tamga.WithClock(trustedNow), // not the local clock if you can avoid it
	)

	var expired *tamga.LicenseExpiredError
	switch {
	case err == nil:
		// Gate features on the SIGNED entitlements or metadata only, never on
		// a JSON:API `included` block.
		attrs := pair.License.Payload.Data.Attributes
		fmt.Printf("offline: licence %s, entitlements %v\n", pair.License.Payload.Data.ID, attrs.Entitlements)
	case errors.As(err, &expired):
		// A grace period is your policy to apply: the verified payload is
		// still readable.
		fmt.Printf("licence expired at %s; signed limits still readable\n", expired.Expiry)
	default:
		log.Fatalf("offline verification failed: %v", err)
	}
}

// trustedNow returns the time used for every expiry check. A server-supplied
// timestamp that the application persists is better than the system clock,
// which a user can wind back; the system clock is the fallback here.
func trustedNow() int64 { return time.Now().Unix() }
