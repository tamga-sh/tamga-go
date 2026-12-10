package tamga

import (
	"context"
	"fmt"
)

// GenerateOfflineProof requests a lightweight, air-gapped-friendly
// alternative to full machine checkout (CheckOutMachine): "prove this
// machine is still valid" without downloading a full offline file.
// POST /v1/accounts/{account_id}/machines/{id}/actions/generate-offline-proof.
//
// ⚠️ Not callable with a license key. Like ResetHeartbeat, the server
// gates this action on the caller's ROLE rather than on a permission, and
// the LicenseToken role is not in the allowed set — a client
// authenticated with WithLicenseKey gets 403 FORBIDDEN on every call
// regardless of policy configuration, even though that role does hold the
// machine.proofs.generate permission. Use a BearerAuth token with an
// admin/developer/product/environment (or sales/support agent) role.
// VerifyOfflineProofV3 needs no credential at all and is unaffected.
//
// dataset, if nil, defaults to {} in the request body — the server
// requires a JSON object (not an array/scalar), failing with an error
// matching ErrDatasetInvalid otherwise.
//
// Always signed with the account's ML-DSA-87 key (a "v3." proof, context
// string "tamga/offline-proof/v3"),
// regardless of the license — there is no per-license signing scheme.
// Returns the updated machine resource plus the "v3.<payload>.<signature>"
// proof string; verify it fully offline with VerifyOfflineProofV3 (proof_v3.go)
// against a key set compiled into the calling application.
//
// The signature covers the ASCII bytes of the payload segment as served, so
// the dataset's JSON serialization is no longer a concern: the verifier checks
// the signature first and only then decodes the payload.
//
// Older servers' "v1x0." and "v2." proofs are not produced any more and do
// not verify; the minimum server version is 0.6.0.
func (c *Client) GenerateOfflineProof(ctx context.Context, machineID string, dataset map[string]any) (*Machine, string, error) {
	if dataset == nil {
		dataset = map[string]any{}
	}
	body := map[string]any{"meta": map[string]any{"dataset": dataset}}
	path := fmt.Sprintf("/machines/%s/actions/generate-offline-proof", escapePathSegment(machineID))

	type proofMeta struct {
		Proof string `json:"proof"`
	}
	machine, meta, err := decodeJSONAPIWithMeta[Machine, proofMeta](ctx, c, "POST", path, body)
	if err != nil {
		return nil, "", err
	}
	return &machine, meta.Proof, nil
}
