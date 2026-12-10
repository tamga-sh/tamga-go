package tamga

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

func TestGenerateOfflineProof_RequestResponseRoundTrip(t *testing.T) {
	var gotBody map[string]any
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(`{"data":` + representativeMachineJSON + `,"meta":{"proof":"v1x0.c2lnbmF0dXJl"}}`))
	})
	defer closeFn()

	machine, proof, err := c.GenerateOfflineProof(context.Background(), "mach-id", map[string]any{"cores": 4})
	if err != nil {
		t.Fatalf("GenerateOfflineProof() error = %v", err)
	}
	if machine.Attributes.Fingerprint != "fp-abc123" {
		t.Errorf("Fingerprint = %q", machine.Attributes.Fingerprint)
	}
	if proof != "v1x0.c2lnbmF0dXJl" {
		t.Errorf("proof = %q", proof)
	}
	meta := gotBody["meta"].(map[string]any)
	dataset := meta["dataset"].(map[string]any)
	if dataset["cores"].(float64) != 4 {
		t.Errorf("dataset = %+v", dataset)
	}
}

func TestGenerateOfflineProof_NilDatasetDefaultsToEmptyObject(t *testing.T) {
	var gotBody map[string]any
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(`{"data":` + representativeMachineJSON + `,"meta":{"proof":"v1x0.c2lnbmF0dXJl"}}`))
	})
	defer closeFn()

	_, _, err := c.GenerateOfflineProof(context.Background(), "mach-id", nil)
	if err != nil {
		t.Fatalf("GenerateOfflineProof() error = %v", err)
	}
	meta := gotBody["meta"].(map[string]any)
	dataset, ok := meta["dataset"].(map[string]any)
	if !ok || len(dataset) != 0 {
		t.Errorf("dataset = %+v, want empty object", meta["dataset"])
	}
}

func TestGenerateOfflineProof_DatasetInvalidMapping(t *testing.T) {
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.api+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"errors":[{"id":"e1","status":"422","code":"DATASET_INVALID","title":"Unprocessable Entity","detail":"dataset must be an object"}]}`))
	})
	defer closeFn()

	_, _, err := c.GenerateOfflineProof(context.Background(), "mach-id", map[string]any{"cores": 4})
	if !errors.Is(err, ErrDatasetInvalid) {
		t.Fatalf("errors.Is(err, ErrDatasetInvalid) = false, err = %v", err)
	}
}
