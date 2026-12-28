package tamga

import (
	"encoding/base64"
	"net/http"
)

// The auth types below are plain structs, so without their String/GoString
// methods a stray log line such as log.Printf("%+v", client) would print the
// license key or token verbatim; each method renders the credential as ***.

// AuthTransport applies one authentication scheme to an outgoing request —
// either a header or a query parameter, matching the server's try-order
// documented in the Tamga API protocol specification §1:
//
//  1. Authorization: Bearer <token>
//  2. Authorization: Basic <base64>  — 3 sub-forms: email:password,
//     token: (token as username, empty password), license:<key>
//  3. Authorization: License <key>   — primary transport for embedded/
//     client SDKs; this SDK's default (see LicenseKeyAuth)
//  4. Cookie: Tamga-Session=<uuid>   — browser/portal only, requires a
//     matching Origin header; implemented here for completeness only
//  5. ?token=/?auth= query parameter
//
// Tokens are opaque strings: the server documents tok-/prod-/env-/activ-/
// lic- prefixes by type, but every issued token actually gets the tok-
// prefix regardless of type today — this package deliberately does not
// build prefix-based type detection against that documented-but-
// unimplemented convention.
type AuthTransport interface {
	// Apply mutates req in place, adding whatever header or query
	// parameter this transport uses to authenticate the request.
	Apply(req *http.Request)
}

// BearerAuth sends Authorization: Bearer <token>.
type BearerAuth struct {
	Token string
}

// Apply implements AuthTransport.
func (a BearerAuth) Apply(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+a.Token)
}

// String implements fmt.Stringer without exposing the credential.
func (a BearerAuth) String() string { return "tamga.BearerAuth{Token: ***}" }

// GoString implements fmt.GoStringer without exposing the credential.
func (a BearerAuth) GoString() string { return a.String() }

// BasicAuth sends Authorization: Basic <base64(user:pass)>, in one of the
// three sub-forms the server accepts. Construct via NewBasicAuthEmailPassword,
// NewBasicAuthToken, or NewBasicAuthLicenseKey — the zero value has no
// well-defined wire form.
type BasicAuth struct {
	userPass string
}

// NewBasicAuthEmailPassword builds the base64(email:password) sub-form.
func NewBasicAuthEmailPassword(email, password string) BasicAuth {
	return BasicAuth{userPass: email + ":" + password}
}

// NewBasicAuthToken builds the base64(token:) sub-form — the token as
// username, empty password.
func NewBasicAuthToken(token string) BasicAuth {
	return BasicAuth{userPass: token + ":"}
}

// NewBasicAuthLicenseKey builds the base64(license:<key>) sub-form.
func NewBasicAuthLicenseKey(key string) BasicAuth {
	return BasicAuth{userPass: "license:" + key}
}

// Apply implements AuthTransport.
func (a BasicAuth) Apply(req *http.Request) {
	encoded := base64.StdEncoding.EncodeToString([]byte(a.userPass))
	req.Header.Set("Authorization", "Basic "+encoded)
}

// String implements fmt.Stringer without exposing the credential.
func (a BasicAuth) String() string { return "tamga.BasicAuth{credentials: ***}" }

// GoString implements fmt.GoStringer without exposing the credential.
func (a BasicAuth) GoString() string { return a.String() }

// LicenseKeyAuth sends Authorization: License <key> — the primary
// transport for embedded/client SDKs validating against a raw license key,
// and this SDK's own default (see New in client.go), independent of the
// server's Bearer-first try-order.
//
// ⚠️ Authentication IS enforced, and this transport is conditional on
// server-side configuration. Three things can refuse the key before any
// handler runs, all as a 401:
//
//   - The policy's authentication_strategy must be LICENSE or MIXED.
//     It defaults to TOKEN, under which every request fails
//     LICENSE_NOT_ALLOWED (ErrLicenseNotAllowed). This is the one to
//     check first when a brand-new integration 401s on every call.
//   - A suspended license never authenticates: LICENSE_SUSPENDED
//     (ErrLicenseSuspended).
//   - An expired license authenticates under every expiration strategy
//     except REVOKE_ACCESS, which answers LICENSE_EXPIRED
//     (ErrLicenseExpired).
//
// Past that gate, a license key authenticates as the LicenseToken role,
// which is narrower than a bearer token: ResetHeartbeat and
// GenerateOfflineProof are role-gated above it and always 403 — see their
// doc comments.
type LicenseKeyAuth struct {
	Key string
}

// Apply implements AuthTransport.
func (a LicenseKeyAuth) Apply(req *http.Request) {
	req.Header.Set("Authorization", "License "+a.Key)
}

// String implements fmt.Stringer without exposing the credential.
func (a LicenseKeyAuth) String() string { return "tamga.LicenseKeyAuth{Key: ***}" }

// GoString implements fmt.GoStringer without exposing the credential.
func (a LicenseKeyAuth) GoString() string { return a.String() }

// SessionCookieAuth sends Cookie: Tamga-Session=<uuid>. The server accepts it
// only together with a matching Origin header, which the Client adds for this
// transport (see WithPortalOrigin and DefaultPortalOrigin). It is browser and
// portal oriented and is not relevant to a non-browser SDK consumer — most callers should use LicenseKeyAuth,
// BearerAuth, or BasicAuth instead.
type SessionCookieAuth struct {
	SessionID string
}

// Apply implements AuthTransport.
func (a SessionCookieAuth) Apply(req *http.Request) {
	// gosec's G124 flags http.Cookie literals missing Secure/HttpOnly/
	// SameSite, a rule meant for server-side Set-Cookie response headers —
	// those attributes have no meaning on an outgoing request's Cookie
	// header (http.Request.AddCookie only ever reads Name/Value), so
	// there's nothing to set here.
	req.AddCookie(&http.Cookie{Name: "Tamga-Session", Value: a.SessionID}) //nolint:gosec // G124 is response-cookie-only; see comment above
}

// String implements fmt.Stringer without exposing the credential.
func (a SessionCookieAuth) String() string { return "tamga.SessionCookieAuth{SessionID: ***}" }

// GoString implements fmt.GoStringer without exposing the credential.
func (a SessionCookieAuth) GoString() string { return a.String() }

// QueryParamAuth sends the token as a `?token=` query parameter (the
// server also accepts `?auth=` as a synonym; this transport sends `token`
// since it mirrors the `Bearer <token>` semantics of the transport it
// substitutes for).
type QueryParamAuth struct {
	Token string
}

// Apply implements AuthTransport.
func (a QueryParamAuth) Apply(req *http.Request) {
	q := req.URL.Query()
	q.Set("token", a.Token)
	req.URL.RawQuery = q.Encode()
}

// String implements fmt.Stringer without exposing the credential.
func (a QueryParamAuth) String() string { return "tamga.QueryParamAuth{Token: ***}" }

// GoString implements fmt.GoStringer without exposing the credential.
func (a QueryParamAuth) GoString() string { return a.String() }

// DefaultAPIVersion is the Tamga-Version header value this SDK sends
// unless overridden via WithAPIVersion. The server's own default is "1.8"
// if the header is omitted entirely, but this SDK never relies on that —
// it always sends an explicit value, pinned per SDK major version, so
// server-side API evolution can't silently change response shapes
// underneath a released SDK version.
const DefaultAPIVersion = "1.8"

// userAgent is the default User-Agent sent for support/debugging purposes,
// even though the server has no requirement or handling for it.
//
// The version here is rewritten in place by release-please on every release —
// the trailing annotation marks the line for its generic updater, which
// replaces the semver-looking token on it. transport.go is registered under
// "extra-files" in release-please-config.json so the updater actually visits
// this file. Do not hand-edit the version or drop the annotation: without it
// the constant silently drifts and misreports the SDK version to the server.
const userAgent = "tamga-go/1.9.0" // x-release-please-version

// sanitizeVersion filters a Tamga-Version header value down to the
// server's accepted character set (alphanumeric plus '.'/'-'), truncated
// to 32 characters, matching the server's own filter-then-truncate
// behavior. Disallowed characters are dropped, not replaced.
func sanitizeVersion(version string) string {
	out := make([]byte, 0, len(version))
	for i := 0; i < len(version) && len(out) < 32; i++ {
		c := version[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-':
			out = append(out, c)
		}
	}
	return string(out)
}

// ResponseInfo carries response headers a caller may want to read off any
// successful response or *APIError for support/debugging purposes.
//
// X-RateLimit-* is a different case and this comment used to get it wrong.
// It claimed the headers were "declared in the CORS allowlist only, never set
// by any handler". They are set: the rate-limit middleware writes four of them
// — x-ratelimit-limit, -remaining, -reset and -window — onto the response it
// is about to return, throttled or not. The same four are also in the CORS
// expose list, and that is what the old claim confused with "only there".
//
// They are still not modeled here, but for a real reason rather than a wrong
// one: surfacing them means adding fields to this struct, which breaks unkeyed
// composite literals and so belongs in a minor. Two things to get right when
// that happens. x-ratelimit-reset is an absolute Unix timestamp, not a delay,
// so sleeping for its value parks a caller for decades. And absence must stay
// distinguishable from zero: the middleware skips the block entirely when no
// limiter is configured, on OPTIONS preflight, and — being installed with
// route_layer — on any unmatched path, so reading a missing remaining as 0
// throttles a client against a server that is not limiting it.
type ResponseInfo struct {
	// TamgaVersion is the Tamga-Version header echoed back by the server.
	TamgaVersion string
	// TamgaEdition is "EE" or "CE".
	TamgaEdition string
	// TamgaMode is "singleplayer" or "multiplayer".
	TamgaMode string
	// TamgaEnvironment is the code of the environment the request resolved
	// to, echoed by the server only when one was selected or inherited.
	TamgaEnvironment string
	// RequestID is X-Request-Id, useful to log for support — correlates a
	// client-side error with server-side logs.
	RequestID string
}

// ResponseInfoFromHeader extracts the known response headers from h.
// Missing headers are left as the empty string rather than causing an
// error — this is diagnostic metadata, not required for correctness.
func ResponseInfoFromHeader(h http.Header) ResponseInfo {
	return ResponseInfo{
		TamgaVersion: h.Get("Tamga-Version"),
		TamgaEdition: h.Get("Tamga-Edition"),
		TamgaMode:    h.Get("Tamga-Mode"),
		RequestID:    h.Get("X-Request-Id"),

		TamgaEnvironment: h.Get("Tamga-Environment"),
	}
}
