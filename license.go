package tamga

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// License is the `licenses` JSON:API resource (Tamga API protocol
// specification §2). Field set matches the server's actual
// LicenseResource/LicenseAttributes serializer — notably, no
// `relationships` object exists on this resource today.
//
// IDs (License.ID, and every other resource/relationship ID in this
// package) are modeled as plain strings, not a dedicated UUID type: this
// package's only external dependency is golang.org/x/crypto (for HKDF, see
// internal/crypto/hkdf.go) — pulling in a UUID package solely to wrap an
// already-string-shaped wire value would spend that single-dependency
// budget on nothing.
type License struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Attributes LicenseAttributes `json:"attributes"`
}

// LicenseAttributes is the attribute bag of a License resource.
type LicenseAttributes struct {
	// PolicyID and ProductID are always present in a signed .lic payload and
	// in an online validate response. An empty string means the server did
	// not send them (an older server on a route that omits them).
	PolicyID  string `json:"policy_id"`
	ProductID string `json:"product_id"`
	// OwnerID, GroupID and EnvironmentID are the optional relationships.
	OwnerID       *string `json:"owner_id"`
	GroupID       *string `json:"group_id"`
	EnvironmentID *string `json:"environment_id"`
	// MaxCores, MaxMemory (megabytes), MaxDisk (megabytes) and MaxProcesses
	// are the policy-derived limits; nil means unlimited, as with MaxMachines.
	MaxCores     *int64 `json:"max_cores"`
	MaxMemory    *int64 `json:"max_memory"`
	MaxDisk      *int64 `json:"max_disk"`
	MaxProcesses *int64 `json:"max_processes"`
	// Entitlements are the entitlement codes, sorted ascending, signed into a
	// checkout payload. nil means the field was absent (an ordinary license
	// response, or a file from a server that predates it) — NOT "no
	// entitlements"; an empty non-nil slice means the license holds none.
	// Gate features on this field or on Metadata, never on a JSON:API
	// `included` block, which is not covered by the signature.
	Entitlements    []string        `json:"entitlements"`
	MaxMachines     *int32          `json:"max_machines"`
	Key             *string         `json:"key"`
	LastCheckInAt   *string         `json:"last_check_in_at"`
	Expiry          *string         `json:"expiry"`
	LastCheckOutAt  *string         `json:"last_check_out_at"`
	Name            *string         `json:"name"`
	LastValidatedAt *string         `json:"last_validated_at"`
	Scheme          *string         `json:"scheme"`
	MaxUsers        *int32          `json:"max_users"`
	Updated         string          `json:"updated"`
	Created         string          `json:"created"`
	Status          string          `json:"status"`
	Metadata        json.RawMessage `json:"metadata"`
	MachinesCount   int32           `json:"machines_count"`
	Protected       bool            `json:"protected"`
	Floating        bool            `json:"floating"`
	Strict          bool            `json:"strict"`
	Encrypted       bool            `json:"encrypted"`
	Suspended       bool            `json:"suspended"`
}

// String implements fmt.Stringer with the license key redacted, so printing a
// License (log.Printf("%+v", lic)) cannot leak it. JSON encoding is left
// untouched: a License round-trips through json.Marshal unchanged.
func (a LicenseAttributes) String() string {
	type plain LicenseAttributes // drops the methods, so Sprintf cannot recurse
	if a.Key != nil {
		masked := "***"
		a.Key = &masked
	}
	return fmt.Sprintf("%+v", plain(a))
}

// GoString implements fmt.GoStringer; see String.
func (a LicenseAttributes) GoString() string { return a.String() }

// Scope constrains ValidateByID, sent as meta.scope in the request body.
// Every field is optional — nil/omitted means "no constraint, skip this
// check."
//
// Six of the eight fields are enforced server-side:
//
//   - Product, Policy, User, Environment — compared against the license's
//     own relationships.
//   - Entitlements — a list of entitlement CODEs (the developer-facing
//     identifier, not the UUIDs attach/detach take). Compared
//     case-insensitively and de-duplicated, and satisfied by the union of
//     directly-attached and policy-inherited entitlements. An empty slice
//     asserts nothing. A miss yields ValidationCodeEntitlementsMissing.
//   - Fingerprint — matched against ANY machine registered on the
//     license, regardless of that machine's heartbeat status. This is the
//     anti-key-sharing check. A miss yields
//     ValidationCodeFingerprintScopeMismatch.
//
// ⚠️ Version and Checksum are NOT enforced and are NOT inert either. The
// server rejects the whole request with 422 SCOPE_NOT_SUPPORTED the
// moment either one is present — before running any validation — so the
// caller gets an *APIError and never sees meta.valid at all. Because
// setting them can only break a call that would otherwise have worked,
// this SDK no longer transmits them: both fields are retained for source
// compatibility and are silently dropped by (Scope).MarshalJSON. Setting
// them is a no-op; stop setting them.
type Scope struct {
	Product     *string `json:"product,omitempty"`
	Policy      *string `json:"policy,omitempty"`
	User        *string `json:"user,omitempty"`
	Environment *string `json:"environment,omitempty"`
	Fingerprint *string `json:"fingerprint,omitempty"`
	// Version is deprecated and never sent on the wire: the server
	// answers 422 SCOPE_NOT_SUPPORTED for it and fails the entire
	// validate call. Retained so existing code still compiles.
	//
	// Deprecated: not supported by the server; setting it has no effect.
	Version *string `json:"version,omitempty"`
	// Checksum is deprecated and never sent on the wire, for the same
	// reason as Version.
	//
	// Deprecated: not supported by the server; setting it has no effect.
	Checksum     *string  `json:"checksum,omitempty"`
	Entitlements []string `json:"entitlements,omitempty"`
}

// MarshalJSON emits the scope object the server actually accepts, with
// Version and Checksum omitted no matter what the caller set them to.
//
// Dropping them silently is the deliberate choice here. The alternative —
// transmitting them and letting the request fail — turns a field that
// used to do nothing into one that breaks the entire validate call with a
// 422, which is a strictly worse outcome for a caller upgrading a patch
// release. Callers who need version or checksum enforcement have to do it
// themselves; the server offers no scope for it.
func (s Scope) MarshalJSON() ([]byte, error) {
	// A distinct type is required: marshaling *Scope from inside
	// Scope.MarshalJSON would recurse forever. `type alias Scope` drops
	// the method set while keeping the field tags.
	type alias struct {
		Product      *string  `json:"product,omitempty"`
		Policy       *string  `json:"policy,omitempty"`
		User         *string  `json:"user,omitempty"`
		Environment  *string  `json:"environment,omitempty"`
		Fingerprint  *string  `json:"fingerprint,omitempty"`
		Entitlements []string `json:"entitlements,omitempty"`
	}
	return json.Marshal(alias{
		Product:      s.Product,
		Policy:       s.Policy,
		User:         s.User,
		Environment:  s.Environment,
		Fingerprint:  s.Fingerprint,
		Entitlements: s.Entitlements,
	})
}

// ValidateByKey validates a license by its raw key, with no scope other than
// the client's product pin (WithProductID). It is ValidateByKeyWithScope with
// a nil scope; prefer that and assert a product.
// POST /v1/accounts/{account_id}/licenses/actions/validate-key.
//
// ⚠️ A nil error does not mean the license is valid: check meta.IsValid().
func (c *Client) ValidateByKey(ctx context.Context, key string) (*License, *ValidationMeta, error) {
	return c.ValidateByKeyWithScope(ctx, key, nil)
}

// ValidateByKeyWithScope validates a license by its raw key under a Scope,
// sent as the top-level "scope" member of the flat body. The scope takes the
// same members as ValidateByID's. Always pass Scope.Product (or set
// WithProductID): the key alone is valid for whichever product issued it.
//
// An older server drops the scope silently; the client therefore also
// compares the reply's product_id and policy_id against the effective scope
// and reports PRODUCT_SCOPE_MISMATCH / POLICY_SCOPE_MISMATCH itself.
//
// ⚠️ A nil error does not mean the license is valid: check meta.IsValid().
func (c *Client) ValidateByKeyWithScope(ctx context.Context, key string, scope *Scope) (*License, *ValidationMeta, error) {
	effective := c.effectiveScope(scope)
	body := map[string]any{"key": key}
	if effective != nil {
		body["scope"] = effective
	}
	license, meta, err := decodeValidation[License, ValidationMeta](ctx, c, "POST", "/licenses/actions/validate-key", body)
	if err != nil {
		return nil, nil, err
	}
	assertScope(effective, &license, &meta)
	return &license, &meta, nil
}

// effectiveScope merges the client's product pin into scope without mutating
// the caller's value. An explicit Scope.Product wins over the pin.
func (c *Client) effectiveScope(scope *Scope) *Scope {
	if c.productID == "" {
		return scope
	}
	merged := Scope{}
	if scope != nil {
		merged = *scope
	}
	if merged.Product == nil {
		pin := c.productID
		merged.Product = &pin
	}
	return &merged
}

// assertScope is the client-side defence in depth behind the scope, and it
// fails CLOSED: when the scope names a product (or policy) and the reply's
// license resource carries a different one — or none at all — the verdict
// becomes valid=false with PRODUCT_SCOPE_MISMATCH (POLICY_SCOPE_MISMATCH),
// whatever code the server reported. A reply that cannot show it belongs to the
// requested product is not trusted to. Only 2xx replies get here; a non-2xx
// reply is the usual typed error and is never relabelled.
func assertScope(scope *Scope, license *License, meta *ValidationMeta) {
	if scope == nil {
		return
	}
	attrs := license.Attributes
	switch {
	case scope.Product != nil && !strings.EqualFold(attrs.ProductID, *scope.Product):
		meta.Valid, meta.Code = false, ValidationCodeProductScopeMismatch
		meta.Detail = "the license is not shown to belong to the requested product"
	case scope.Policy != nil && !strings.EqualFold(attrs.PolicyID, *scope.Policy):
		meta.Valid, meta.Code = false, ValidationCodePolicyScopeMismatch
		meta.Detail = "the license is not shown to belong to the requested policy"
	}
}

// ValidateByIDOptions configures ValidateByID.
type ValidateByIDOptions struct {
	// Scope, if set, constrains validation — see Scope's doc comment for
	// which fields are enforced and why Version/Checksum are never sent.
	Scope *Scope
	// SkipTouch, when true, suppresses the last_validated_at update side
	// effect — useful for polling validity without affecting
	// check-in/telemetry timestamps. Defaults to false.
	SkipTouch bool
}

// ValidateByID validates a license by ID, optionally constrained by a
// Scope. POST /v1/accounts/{account_id}/licenses/{license_id}/actions/validate.
// opts may be nil, in which case the request body is
// `{"meta":{"skip_touch":false}}` (Scope entirely omitted).
func (c *Client) ValidateByID(ctx context.Context, licenseID string, opts *ValidateByIDOptions) (*License, *ValidationMeta, error) {
	meta := map[string]any{"skip_touch": false}
	var callerScope *Scope
	if opts != nil {
		meta["skip_touch"] = opts.SkipTouch
		callerScope = opts.Scope
	}
	effective := c.effectiveScope(callerScope)
	if effective != nil {
		meta["scope"] = effective
	}
	body := map[string]any{"meta": meta}
	path := fmt.Sprintf("/licenses/%s/actions/validate", escapePathSegment(licenseID))
	license, validationMeta, err := decodeValidation[License, ValidationMeta](ctx, c, "POST", path, body)
	if err != nil {
		return nil, nil, err
	}
	assertScope(effective, &license, &validationMeta)
	return &license, &validationMeta, nil
}

// QuickValidate validates a license by ID and returns only the outcome
// (no license resource) — cheaper than ValidateByID when the caller only
// needs the result. GET /v1/accounts/{account_id}/licenses/{license_id}/actions/validate.
//
// ⚠️ NOT PRODUCT-BOUND. The reply is flat — no license resource, so no
// product_id or policy_id — and GET quick-validate takes no scope. WithProductID
// and every client-side scope assertion therefore CANNOT apply to it: a key of
// another product comes back as an ordinary valid verdict. A client with a
// product pin, or any explicit Scope, must call ValidateByID (the scoped POST)
// instead; this method does not refuse a pinned client, so that choice is
// yours.
//
// Unlike every other endpoint in this package, the response is plain
// application/json with a flat {ts, valid, detail, code} body — no "data"
// envelope (Tamga API protocol specification §1/§2) — decodeFlat
// implements that special case.
//
// ⚠️ This call normally writes last_validated_at as a side effect, but
// the server SKIPS that write whenever the request carries an Origin
// header — and the response is byte-identical either way, so the caller
// cannot tell which happened. This SDK sets Origin only for SessionCookieAuth,
// but a proxy, service mesh, or middleware in front of the call can add one,
// and then quick-validate silently stops recording anything.
//
// That silence has teeth: a license with no machines and a NULL
// last_validated_at reports status INACTIVE forever, and the check-in
// overdue worker uses the same column as its baseline, so it keeps firing
// license.check-in-overdue webhooks. CheckIn does not help — it writes
// last_check_in_at, a different column. If you need the write to be
// guaranteed, call ValidateByID (with SkipTouch false) instead: the POST
// route has no Origin branch at all.
func (c *Client) QuickValidate(ctx context.Context, licenseID string) (*ValidationMeta, error) {
	path := fmt.Sprintf("/licenses/%s/actions/validate", escapePathSegment(licenseID))
	meta, err := decodeValidationFlat[ValidationMeta](ctx, c, "GET", path)
	if err != nil {
		return nil, err
	}
	return &meta, nil
}

// CheckIn bumps a license's last_check_in_at.
// POST /v1/accounts/{account_id}/licenses/{license_id}/actions/check-in,
// no body. Returns the updated license resource (no meta on this
// response, unlike validate).
//
// Fails with an error matching ErrCheckInNotRequired (via errors.Is) if
// the license's policy has require_check_in: false — callers should check
// that flag on the license's policy before scheduling periodic check-ins,
// rather than reacting to this error with retry logic.
func (c *Client) CheckIn(ctx context.Context, licenseID string) (*License, error) {
	path := fmt.Sprintf("/licenses/%s/actions/check-in", escapePathSegment(licenseID))
	license, err := decodeJSONAPI[License](ctx, c, "POST", path, nil)
	if err != nil {
		return nil, err
	}
	return &license, nil
}
