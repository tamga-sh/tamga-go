// Command checkout_machine demonstrates downloading, verifying, and
// (optionally) decrypting a .machine offline machine file entirely
// offline once downloaded. Machine files are signed with the account's
// ML-DSA-87 key, exactly like license files, so there is no scheme to
// choose.
//
// Run (pubkey is the account's base64 SubjectPublicKeyInfo DER, 2614 bytes):
//
//	go run ./examples/checkout_machine \
//	  -account acct-123 -key lic-abc123 -machine mach-id \
//	  -pubkey <base64 pubkey> \
//	  [-encrypt -fingerprint this-machine-fingerprint]
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	var (
		accountID   = flag.String("account", "", "Tamga account ID (required)")
		key         = flag.String("key", "", "license key, used both as the auth credential and (if -encrypt) part of the decryption key (required)")
		machineID   = flag.String("machine", "", "machine ID to check out (required)")
		pubKeyB64   = flag.String("pubkey", "", "base64-encoded SPKI DER ML-DSA-87 public key for this account (required)")
		encrypt     = flag.Bool("encrypt", false, "request an AES-256-GCM-encrypted checkout file")
		fingerprint = flag.String("fingerprint", "", "this machine's fingerprint, required if -encrypt is set (machine files need both the license key AND fingerprint to decrypt)")
	)
	flag.Parse()
	if *accountID == "" || *key == "" || *machineID == "" || *pubKeyB64 == "" {
		log.Fatal("usage: checkout_machine -account <account-id> -key <license-key> -machine <machine-id> -pubkey <base64-pubkey> [-encrypt -fingerprint <fp>]")
	}

	der, err := base64.StdEncoding.DecodeString(*pubKeyB64)
	if err != nil {
		log.Fatalf("-pubkey must be base64: %v", err)
	}
	pubKey, err := tamga.ParsePKIXPublicKey(der)
	if err != nil {
		log.Fatalf("-pubkey must be a 2614-byte ML-DSA-87 SubjectPublicKeyInfo: %v", err)
	}

	client, err := tamga.New(*accountID, tamga.WithLicenseKey(*key))
	if err != nil {
		log.Fatalf("tamga.New: %v", err)
	}
	ctx := context.Background()

	file, err := client.CheckOutMachine(ctx, *machineID, tamga.CheckOutOptions{Encrypt: *encrypt})
	if err != nil {
		log.Fatalf("CheckOutMachine: %v", err)
	}
	fmt.Printf("downloaded .machine file, alg=%s\n", file.Alg)

	licenseKeyForDecrypt, fingerprintForDecrypt := "", ""
	if *encrypt {
		if *fingerprint == "" {
			log.Fatal("-fingerprint is required when -encrypt is set")
		}
		licenseKeyForDecrypt, fingerprintForDecrypt = *key, *fingerprint
	}
	payload, err := file.Verify(pubKey, licenseKeyForDecrypt, fingerprintForDecrypt)

	// A machine file's signed exp is enforced, so "expired" has to be told
	// apart from "forged" — the first means check out a fresh file, the
	// second means something is wrong. Set file.Now to a server-supplied
	// timestamp if you do not want to trust this machine's clock.
	var expired *tamga.ExpiredError
	if errors.As(err, &expired) {
		log.Fatalf("this .machine file expired at unix %d — check out a fresh one", expired.ExpiresAt)
	}
	if err != nil {
		log.Fatalf("Verify: %v (is -pubkey this account's ML-DSA-87 key, and -encrypt/-fingerprint set correctly?)", err)
	}
	// Claims.ExpiresAt is 0 when the checkout carried no ttl: that file
	// genuinely never expires, and its absence is not an error.
	fmt.Printf("verified offline: machine fingerprint=%s heartbeat_status=%s exp=%d jti=%s\n",
		payload.Data.Attributes.Fingerprint, payload.Data.Attributes.HeartbeatStatus,
		payload.Claims.ExpiresAt, payload.Claims.ID)
}
