// Command validate demonstrates ValidateByKeyWithScope pinned to a product,
// and ValidateByID with a populated Scope (here: the machine fingerprint).
//
// Run:
//
//	go run ./examples/validate -account acct-123 -key lic-abc123 -product <product-uuid>
package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	var (
		accountID = flag.String("account", "", "Tamga account ID (required)")
		key       = flag.String("key", "", "license key to validate (required)")
		productID = flag.String("product", "", "the product this program serves (required)")
		baseURL   = flag.String("base-url", "", "override the API base URL (default https://api.tamga.sh)")
	)
	flag.Parse()
	if *accountID == "" || *key == "" || *productID == "" {
		log.Fatal("usage: validate -account <account-id> -key <license-key> -product <product-id> [-base-url <url>]")
	}

	opts := []tamga.Option{tamga.WithLicenseKey(*key)}
	if *baseURL != "" {
		opts = append(opts, tamga.WithBaseURL(*baseURL))
	}
	client, err := tamga.New(*accountID, opts...)
	if err != nil {
		log.Fatalf("tamga.New: %v", err)
	}

	ctx := context.Background()

	// ValidateByKeyWithScope: a license key is valid for whichever product
	// issued it, so always say which product you serve. A mismatch comes
	// back as valid=false with PRODUCT_SCOPE_MISMATCH — the client checks the
	// reply itself too, so even a server that drops the scope cannot pass
	// another product's license.
	license, meta, err := client.ValidateByKeyWithScope(ctx, *key, &tamga.Scope{Product: productID})
	if err != nil {
		log.Fatalf("ValidateByKeyWithScope: %v", err)
	}
	// A nil error says nothing about validity — only meta does.
	if !meta.IsValid() {
		log.Fatalf("ValidateByKeyWithScope: not valid: %s (%s)", meta.Code, meta.Detail)
	}
	fmt.Printf("ValidateByKeyWithScope: valid=%v code=%s license_id=%s\n", meta.Valid, meta.Code, license.ID)

	// ValidateByID with a populated Scope. Product/Policy/User/
	// Environment/Entitlements/Fingerprint are all enforced server-side;
	// a fingerprint miss comes back as FINGERPRINT_SCOPE_MISMATCH, which
	// is what makes this the anti-key-sharing check. Scope.Version and
	// Scope.Checksum are deprecated and never transmitted — the server
	// answers 422 SCOPE_NOT_SUPPORTED for them and fails the whole call,
	// so the SDK drops them. See Scope's doc comment in license.go.
	scope := &tamga.Scope{
		Product:     productID,
		Fingerprint: strPtr("this-machine-fingerprint"),
	}
	_, scopedMeta, err := client.ValidateByID(ctx, license.ID, &tamga.ValidateByIDOptions{
		Scope:     scope,
		SkipTouch: true, // polling validity without bumping last_validated_at
	})
	if err != nil {
		log.Fatalf("ValidateByID: %v", err)
	}
	fmt.Printf("ValidateByID: valid=%v code=%s\n", scopedMeta.Valid, scopedMeta.Code)
}

func strPtr(s string) *string { return &s }
