// Command offline_activation walks the offline (air-gapped) activation flow of
// one machine: build a request, carry it to the offline activation page, import
// the bundle that comes back, verify it at every start, and hand the seat back.
//
//	go run ./examples/offline_activation request    -account A -product P -key K -pubkey B64 -page https://console.example.com
//	go run ./examples/offline_activation import     -account A -product P -key K -pubkey B64 -bundle activation.tamga
//	go run ./examples/offline_activation renew      -account A -product P -key K -pubkey B64 -page https://console.example.com
//	go run ./examples/offline_activation verify     -account A -product P -key K -pubkey B64
//	go run ./examples/offline_activation deactivate -account A -product P -key K -pubkey B64
//
// -pubkey is the account's base64 SPKI DER ML-DSA-87 public key, compiled into
// a real application (never fetched at runtime). -dir overrides where the
// sealed state is kept. The fingerprint is this machine's hardware
// fingerprint; use a CustomFingerprint if your product names its own.
//
// A real application can render the request URL as a QR code on the device's
// screen; this example only prints it.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: offline_activation request|renew|import|verify|deactivate [flags]")
	}
	command := os.Args[1]
	fs := flag.NewFlagSet(command, flag.ExitOnError)
	var (
		accountID = fs.String("account", "", "Tamga account ID (required)")
		productID = fs.String("product", "", "product ID (required)")
		key       = fs.String("key", "", "license key (required)")
		pubKey    = fs.String("pubkey", "", "base64 SPKI DER ML-DSA-87 public key of the account (required)")
		pageURL   = fs.String("page", "", "console origin, to print the offline activation page URL")
		dir       = fs.String("dir", "", "directory for the sealed state (default: the platform's data directory)")
		bundle    = fs.String("bundle", "", "the .tamga bundle file (import)")
		namespace = fs.String("namespace", "offline-activation-example", "fingerprint namespace")
	)
	if err := fs.Parse(os.Args[2:]); err != nil {
		log.Fatal(err)
	}
	if *accountID == "" || *productID == "" || *key == "" || *pubKey == "" {
		log.Fatal("-account, -product, -key and -pubkey are required")
	}

	keys, err := tamga.NewSigningKeySetFromPublicKeys(*pubKey)
	if err != nil {
		log.Fatalf("-pubkey: %v", err)
	}
	fp, err := tamga.NewDetector(*namespace).Detect()
	if err != nil {
		log.Fatalf("fingerprint: %v", err)
	}
	cfg := tamga.OfflineConfig{
		AccountID: *accountID, ProductID: *productID, LicenseKey: *key,
		Fingerprint: fp, TrustedKeys: keys, PageBaseURL: *pageURL,
	}
	if *dir != "" {
		if cfg.State, err = tamga.NewFileStateBackend(*dir); err != nil {
			log.Fatal(err)
		}
	}
	activator, err := tamga.NewOfflineActivator(cfg)
	if err != nil {
		log.Fatal(err)
	}

	switch command {
	case "request":
		host, _ := os.Hostname()
		req, err := activator.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{Hostname: host})
		report(err)
		emit(req)
	case "renew":
		req, err := activator.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
		report(err)
		emit(req)
	case "import":
		if *bundle == "" {
			log.Fatal("-bundle is required")
		}
		text, err := readFile(*bundle)
		report(err)
		v, err := activator.ImportBundle(text)
		report(err)
		fmt.Printf("activated: licence %s, machine %s, valid until unix %d (0 = no expiry)\n",
			v.Bundle.LicenseID, v.Bundle.MachineID, v.Bundle.ExpiresAt)
	case "verify":
		// Call this at every start.
		v, err := activator.VerifyInstalled()
		report(err)
		fmt.Printf("licensed: %s, status %s\n", v.License.Payload.Data.ID, v.License.Payload.Data.Attributes.Status)
	case "deactivate":
		req, err := activator.CreateDeactivationReceipt()
		report(err)
		fmt.Println("this machine is deactivated locally; take the receipt to the activation page to free the seat")
		emit(req)
	default:
		log.Fatal("unknown command: use request, renew, import, verify or deactivate")
	}
}

// readFile reads one file through a root opened on its directory.
func readFile(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(path))
	return string(data), err
}

// emit saves the request as a .req file and prints the page URL when there is one.
func emit(req *tamga.OfflineRequest) {
	if err := os.WriteFile(req.FileName, req.FileBytes, 0o600); err != nil {
		log.Fatal(err)
	}
	fmt.Println("request file:", req.FileName)
	if req.URL != "" {
		fmt.Println("open on any connected device:", req.URL)
	}
}

// report turns the errors an application distinguishes into plain guidance.
func report(err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, tamga.ErrClockRollback):
		log.Fatal("the system clock was set back: fix the clock before continuing")
	case errors.Is(err, tamga.ErrStateMissing):
		log.Fatal("nothing is installed here: run `request`, then `import`")
	case errors.Is(err, tamga.ErrStateTampered):
		log.Fatal("the local state is damaged: run `request` to activate again (the same seat is reused)")
	default:
		var expired *tamga.ExpiredError
		if errors.As(err, &expired) {
			log.Fatal("the offline licence has expired: run `request` for a renewal")
		}
		log.Fatal(err)
	}
}
