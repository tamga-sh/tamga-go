package tamga_test

// Integration tests against a running Tamga API. They run only when
// TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and TAMGA_TEST_LICENSE_KEY are all set
// (see the README); the license's policy must accept license-key
// authentication and allow at least one activation and one deactivation.

import (
	"context"
	"os"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
)

func TestLiveServer_ActivateHeartbeatDeactivate(t *testing.T) {
	url, account, key := os.Getenv("TAMGA_TEST_URL"), os.Getenv("TAMGA_TEST_ACCOUNT"), os.Getenv("TAMGA_TEST_LICENSE_KEY")
	if url == "" || account == "" || key == "" {
		t.Skip("live server tests need TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and TAMGA_TEST_LICENSE_KEY")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	client, err := tamga.New(account, tamga.WithBaseURL(url), tamga.WithLicenseKey(key))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	license, _, err := client.ValidateByKey(ctx, key)
	if err != nil {
		t.Fatalf("ValidateByKey() error = %v", err)
	}
	identity, err := tamga.NewInstallationIdentity(&tamga.MemoryStateBackend{})
	if err != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", err)
	}
	machine, meta, err := client.ActivateMachineWith(ctx, identity, tamga.CreateMachineOptions{LicenseID: license.ID}, nil)
	if err != nil {
		t.Fatalf("ActivateMachineWith() error = %v (meta %+v)", err, meta)
	}
	defer func() {
		if derr := client.DeleteMachine(ctx, machine.ID); derr != nil {
			t.Errorf("DeleteMachine() error = %v", derr)
		}
	}()
	if machine.Attributes.FingerprintStrength != tamga.FingerprintStrengthInstallation {
		t.Errorf("FingerprintStrength = %q", machine.Attributes.FingerprintStrength)
	}

	_, first, err := client.PingHeartbeatWithSequence(ctx, machine.ID, identity)
	if err != nil || first == nil || first.Status != tamga.SequenceEnrolled {
		t.Fatalf("first heartbeat = %+v, %v", first, err)
	}
	_, second, err := client.PingHeartbeatWithSequence(ctx, machine.ID, identity)
	if err != nil || second == nil || second.Status != tamga.SequenceOK || second.Value == first.Value {
		t.Fatalf("second heartbeat = %+v, %v", second, err)
	}
}
