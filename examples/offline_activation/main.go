// Command offline_activation walks the offline (air-gapped) activation flow of
// one machine: build a request, carry it to the offline activation page, import
// the bundle that comes back, verify it at every start, and hand the seat back.
//
//	export TAMGA_LICENSE_KEY=...   # or pipe the key on stdin with -key-stdin
//	go run ./examples/offline_activation request    -account A -product P -pubkey B64 -page https://console.example.com
//	go run ./examples/offline_activation pending    -account A -product P -pubkey B64
//	go run ./examples/offline_activation import     -account A -product P -pubkey B64 -bundle activation.tamga
//	go run ./examples/offline_activation renew      -account A -product P -pubkey B64 -page https://console.example.com
//	go run ./examples/offline_activation verify     -account A -product P -pubkey B64
//	go run ./examples/offline_activation deactivate -account A -product P -pubkey B64
//	go run ./examples/offline_activation receipts   -account A -product P -pubkey B64
//	go run ./examples/offline_activation clear-receipt -account A -product P -pubkey B64 -jti JTI
//	go run ./examples/offline_activation discard    -account A -product P -pubkey B64
//
// The licence key is read from the TAMGA_LICENSE_KEY environment variable, or
// from standard input with -key-stdin; it is never a command-line flag, because
// arguments are visible to every user of the machine. request is idempotent
// while a request is waiting, so running it again after a restart shows the
// same one; pending and receipts show what is waiting without creating
// anything, and discard drops a waiting request. deactivate releases the
// installed bundle and prints its receipt; every receipt stays listed by
// receipts until clear-receipt confirms it was delivered. -pubkey is the
// account's base64 SPKI DER ML-DSA-87 public key, compiled into a real
// application (never fetched at runtime).
// -dir overrides where the sealed state is kept. The fingerprint is this
// machine's hardware fingerprint; use a CustomFingerprint if your product names
// its own.
//
// A real application can render the request URL as a QR code on the device's
// screen; this example only prints it.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: offline_activation request|pending|renew|import|verify|deactivate|receipts|clear-receipt|discard [flags]")
	}
	command := os.Args[1]
	fs := flag.NewFlagSet(command, flag.ExitOnError)
	var (
		accountID = fs.String("account", "", "Tamga account ID (required)")
		productID = fs.String("product", "", "product ID (required)")
		keyStdin  = fs.Bool("key-stdin", false, "read the license key from standard input instead of TAMGA_LICENSE_KEY")
		pubKey    = fs.String("pubkey", "", "base64 SPKI DER ML-DSA-87 public key of the account (required)")
		pageURL   = fs.String("page", "", "console origin, to print the offline activation page URL")
		dir       = fs.String("dir", "", "directory for the sealed state (default: the platform's data directory)")
		bundle    = fs.String("bundle", "", "the .tamga bundle file (import)")
		jti       = fs.String("jti", "", "id of the bundle whose receipt was delivered (clear-receipt)")
		namespace = fs.String("namespace", "offline-activation-example", "fingerprint namespace")
	)
	if err := fs.Parse(os.Args[2:]); err != nil {
		log.Fatal(err)
	}
	if *accountID == "" || *productID == "" || *pubKey == "" {
		log.Fatal("-account, -product and -pubkey are required")
	}
	key, err := licenseKey(*keyStdin)
	if err != nil {
		log.Fatal(err)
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
		AccountID: *accountID, ProductID: *productID, LicenseKey: key,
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
	case "pending":
		req, err := activator.PendingRequest()
		if errors.Is(err, tamga.ErrOfflineNoPendingRequest) {
			log.Fatal("no request is waiting: run `request` or `renew`")
		}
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
	case "receipts":
		list, err := activator.PendingReceipts()
		report(err)
		if len(list) == 0 {
			fmt.Println("no receipt is waiting")
		}
		for _, r := range list {
			fmt.Println("bundle", r.JTI)
			emit(r.Request)
		}
	case "clear-receipt":
		if *jti == "" {
			log.Fatal("-jti is required: the id printed by `receipts`")
		}
		// Only after the activation page confirmed the seat is free.
		report(activator.ClearDeactivationReceipt(*jti))
		fmt.Println("receipt cleared")
	case "discard":
		report(activator.DiscardPending())
		fmt.Println("the waiting request, if any, was dropped")
	default:
		log.Fatal("unknown command: use request, pending, renew, import, verify, deactivate, receipts, clear-receipt or discard")
	}
}

// licenseKey takes the key from standard input or the environment, never argv.
func licenseKey(fromStdin bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", fmt.Errorf("reading the license key from stdin: %w", err)
		}
		if line = strings.TrimSpace(line); line != "" {
			return line, nil
		}
		return "", errors.New("the license key on stdin is empty")
	}
	if key := os.Getenv("TAMGA_LICENSE_KEY"); key != "" {
		return key, nil
	}
	return "", errors.New("set TAMGA_LICENSE_KEY or pass -key-stdin")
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
