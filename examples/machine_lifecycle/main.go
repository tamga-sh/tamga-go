// Command machine_lifecycle demonstrates the full machine lifecycle:
// create + ActivateMachine (with rollback-delete on an over-limit
// ValidationCode), a background HeartbeatScheduler, and generating +
// verifying a lightweight offline proof.
//
// Run:
//
//	go run ./examples/machine_lifecycle \
//	  -account acct-123 -key lic-abc123 -license lic-id \
//	  -fingerprint this-machine-fingerprint -product <product-id> \
//	  -signing-key <base64 Ed25519 public key compiled into your build>
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	var (
		accountID   = flag.String("account", "", "Tamga account ID (required)")
		key         = flag.String("key", "", "license key (required)")
		licenseID   = flag.String("license", "", "license ID to activate a machine against (required)")
		fingerprint = flag.String("fingerprint", "", "this machine's fingerprint (required)")
		signingKey  = flag.String("signing-key", "", "base64 Ed25519 account public key, for verifying the offline proof (required)")
		productID   = flag.String("product", "", "product ID this client serves (required)")
		heartbeat   = flag.Bool("heartbeat", false, "run a background HeartbeatScheduler for a few ticks before exiting")
	)
	flag.Parse()
	if *accountID == "" || *key == "" || *licenseID == "" || *fingerprint == "" || *productID == "" || *signingKey == "" {
		log.Fatal("usage: machine_lifecycle -account <account-id> -key <license-key> -license <license-id> -fingerprint <fp> -product <product-id> -signing-key <base64-ed25519-pubkey> [-heartbeat]")
	}
	// The key set is compiled into the build, never fetched at runtime: a
	// fetched set lets whoever controls the connection choose the keys that
	// "verify" a proof.
	keys, err := tamga.NewSigningKeySetFromPublicKeys(*signingKey)
	if err != nil {
		log.Fatalf("-signing-key: %v", err)
	}

	client, err := tamga.New(*accountID, tamga.WithLicenseKey(*key), tamga.WithProductID(*productID))
	if err != nil {
		log.Fatalf("tamga.New: %v", err)
	}
	ctx := context.Background()

	// ActivateMachine composes CreateMachine + ValidateByID. A policy
	// limit can stop it at either step and both are reported the same
	// way — a nil *Machine plus an error matching ErrMachineOverLimit,
	// with meta carrying the exact code:
	//
	//   - Under a strict policy the server refuses creation outright
	//     (422 MACHINE_LIMIT_EXCEEDED and friends); no row exists, so
	//     nothing is rolled back.
	//   - Under an overage strategy creation succeeds and the limit only
	//     surfaces at validate; ActivateMachine deletes the row it just
	//     created before returning.
	//
	// Either way, check err before touching the returned machine.
	machine, meta, err := client.ActivateMachine(ctx, tamga.CreateMachineOptions{
		Fingerprint: *fingerprint,
		LicenseID:   *licenseID,
	}, nil)
	if err != nil {
		var rejected *tamga.ActivationRejectedError
		if errors.As(err, &rejected) {
			// Any verdict other than VALID — over a limit, SUSPENDED, EXPIRED,
			// another product — lands here, and the machine was deleted again.
			log.Fatalf("activation rejected (code=%s): %s; rollback error: %v", rejected.Code, rejected.Detail, rejected.RollbackErr)
		}
		log.Fatalf("ActivateMachine: %v", err)
	}
	fmt.Printf("activated machine %s: valid=%v code=%s\n", machine.ID, meta.Valid, meta.Code)

	if *heartbeat {
		hbCtx, cancel := context.WithTimeout(ctx, 3*tamga.DefaultHeartbeatInterval)
		defer cancel()

		// No heartbeat_status is a stop condition, so this callback logs
		// whatever comes back and lets the loop keep ticking. The one
		// signal that ends it is a 404 from the ping — the row is genuinely
		// gone. That, and only that, is where re-activation belongs.
		//
		// There is deliberately no `case ... == tamga.HeartbeatDead` here.
		// A ping writes last_heartbeat_at = NOW() and then derives the
		// status from that same timestamp, so its response is always ALIVE
		// or RESURRECTED; such a branch would be dead code on this route.
		// DEAD does reach this SDK — through CheckOutMachine and
		// GenerateOfflineProof, which read the machine instead of writing
		// it. Handle it there, not in a heartbeat tick.
		onTick := func(m *tamga.Machine, tickErr error) {
			switch {
			case errors.Is(tickErr, tamga.ErrNotFound):
				fmt.Println("heartbeat: machine row is gone (404) — re-activate here")
				cancel()
			case tickErr != nil:
				fmt.Printf("heartbeat: ping failed (will retry on the next tick): %v\n", tickErr)
			default:
				fmt.Printf("heartbeat: status %s\n", m.Attributes.HeartbeatStatus)
			}
		}

		// Interval 0 takes DefaultHeartbeatInterval, which is window/3 of
		// the server's 600s *fallback* window. That is only correct for a
		// policy that leaves heartbeat_duration null; a policy with a
		// shorter window needs an explicit interval passed here.
		scheduler := tamga.NewHeartbeatScheduler(client, machine.ID, 0 /* use the recommended default interval */, tamga.WithHeartbeatOnTick(onTick))
		fmt.Println("running heartbeat scheduler for a few ticks (this will take a while at the real ~200s default interval)...")
		if runErr := scheduler.Run(hbCtx); runErr != nil {
			fmt.Printf("heartbeat scheduler stopped: %v\n", runErr)
		}
	}

	// Offline proof v2: a signed, time-bound statement that this machine is
	// valid. The dataset carries a fresh verifier nonce so a captured proof
	// cannot be replayed, and VerifyOfflineProofV2 insists on a maximum age.
	dataset := map[string]any{"nonce": fmt.Sprintf("n-%d", time.Now().UnixNano())}
	result, err := client.GenerateOfflineProofResult(ctx, machine.ID, dataset)
	if err != nil {
		log.Fatalf("GenerateOfflineProofResult: %v", err)
	}
	if result.ProofV2 == nil {
		log.Fatal("the server returned no proof_v2; it predates offline proofs v2")
	}
	fmt.Printf("generated offline proof: %s\n", *result.ProofV2)

	// Verification works fully offline from this point on — no network
	// access is used below.
	if _, err := tamga.VerifyOfflineProofV2(*result.ProofV2, keys, tamga.ProofV2Expectation{
		AccountID:   *accountID,
		MachineID:   machine.ID,
		Fingerprint: *fingerprint,
		ProductID:   *productID,
		Dataset:     dataset,
	}, 10*time.Minute); err != nil {
		log.Fatalf("VerifyOfflineProofV2: %v", err)
	}
	fmt.Println("offline proof verified successfully")
}
