package tamga

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// HardwareFingerprintScheme is the wire name of the hardware-detection rule
// set. It is the "scheme" component of the hashed input and the
// metadata.fingerprint.scheme the SDK writes on activation. Any change to a
// source, a normalisation rule or the hash input bumps this string.
const HardwareFingerprintScheme = "tamga-hw-v1"

// customFingerprintScheme is the scheme written for a caller-chosen
// ("custom") fingerprint.
const customFingerprintScheme = "custom"

// metadataFingerprintKey is the reserved key under CreateMachineOptions.Metadata.
const metadataFingerprintKey = "fingerprint"

// Source names where a hardware fingerprint was read from. The values are
// stable wire strings: a new source gets a new label and an existing label
// never changes meaning.
type Source string

const (
	// SourceSMBIOSSystemUUID is the SMBIOS system UUID. Default on Windows;
	// on Linux it is read only when the caller pins it (the file is
	// root-only, and the default order never depends on privilege).
	SourceSMBIOSSystemUUID Source = "smbios-system-uuid"
	// SourceSMBIOSSerial is an SMBIOS serial number (Windows: system, then
	// baseboard), or macOS IOPlatformSerialNumber. Linux: pinned only.
	SourceSMBIOSSerial Source = "smbios-serial"
	// SourcePlatformUUID is macOS IOPlatformUUID.
	SourcePlatformUUID Source = "platform-uuid"
	// SourceBootDiskSerial is the serial number of the physical disk the
	// root filesystem (Linux) or system volume (Windows) lives on.
	SourceBootDiskSerial Source = "boot-disk-serial"
	// SourcePermanentMAC is the permanent MAC address of the first physical
	// network adapter. It is the weakest hardware source.
	SourcePermanentMAC Source = "permanent-mac"
	// SourceOSMachineID is an operating-system install id (Linux
	// /etc/machine-id, Windows MachineGuid). It is copied together with a
	// disk image, so it is refused unless AllowOSInstallIDs is set.
	SourceOSMachineID Source = "os-machine-id"
)

// Strength classifies how well a source resists disk imaging and cloning.
// The values are stable wire strings.
type Strength string

const (
	// StrengthHardware is a value burnt into the machine (firmware, disk).
	StrengthHardware Strength = "hardware"
	// StrengthHardwareWeak is a hardware value that changes with a
	// replaceable component, such as a network card.
	StrengthHardwareWeak Strength = "hardware-weak"
	// StrengthOSInstall is an id the operating system generated at install
	// time; a plain disk image carries it to the clone.
	StrengthOSInstall Strength = "os-install"
)

// Strength returns the fixed strength of the source, or "" for a Source
// value this SDK does not define.
func (s Source) Strength() Strength {
	switch s {
	case SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourcePlatformUUID, SourceBootDiskSerial:
		return StrengthHardware
	case SourcePermanentMAC:
		return StrengthHardwareWeak
	case SourceOSMachineID:
		return StrengthOSInstall
	default:
		return ""
	}
}

// Reason says why one source could not produce a fingerprint. The values
// are stable wire strings.
type Reason string

const (
	// ReasonNotOnThisPlatform means the source does not exist on this OS.
	ReasonNotOnThisPlatform Reason = "not-on-this-platform"
	// ReasonPermissionDenied means the OS refused the read.
	ReasonPermissionDenied Reason = "permission-denied"
	// ReasonMissing means the source exists, but this machine has no value for
	// it (a disk without a serial, a truncated table).
	ReasonMissing Reason = "missing"
	// ReasonPlaceholder means the value is a known firmware filler such as
	// "To be filled by O.E.M." and identifies no machine.
	ReasonPlaceholder Reason = "placeholder"
	// ReasonIOError means any other OS error; SourceFailure.OSCode carries it.
	ReasonIOError Reason = "io-error"
)

// allSources lists every defined source, in no significant order.
var allSources = []Source{
	SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourcePlatformUUID,
	SourceBootDiskSerial, SourcePermanentMAC, SourceOSMachineID,
}

// Sentinel errors for the hardware-fingerprint API. Match them with
// errors.Is.
var (
	// ErrNoUsableSource is matched by *NoUsableSourceError.
	ErrNoUsableSource = errors.New("tamga: no usable hardware fingerprint source")
	// ErrInvalidNamespace is returned when the namespace is not a lowercase
	// hyphenated UUID.
	ErrInvalidNamespace = errors.New("tamga: hardware fingerprint namespace must be a lowercase hyphenated UUID")
	// ErrInvalidDetectOptions is returned for a pinned source list that is
	// empty, repeats a source, names an undefined source, or lists
	// os-machine-id without AllowOSInstallIDs.
	ErrInvalidDetectOptions = errors.New("tamga: invalid hardware fingerprint detection options")
	// ErrReservedMetadataKey is returned when the caller's own metadata
	// already holds the reserved key "fingerprint".
	ErrReservedMetadataKey = errors.New(`tamga: metadata key "fingerprint" is reserved for the SDK`)
	// ErrFingerprintInput is returned by WithFingerprint for a nil or empty
	// fingerprint input, or when CreateMachineOptions.Fingerprint is already set.
	ErrFingerprintInput = errors.New("tamga: invalid fingerprint input")
)

// SourceFailure records why one source was unusable. It never carries a
// value read from the machine.
type SourceFailure struct {
	Source Source
	Reason Reason
	// OSCode is the OS error number for ReasonIOError, otherwise 0.
	OSCode int
}

// String renders "source: reason", adding the OS code for io-error.
func (f SourceFailure) String() string {
	if f.Reason == ReasonIOError && f.OSCode != 0 {
		return fmt.Sprintf("%s: %s (os error %d)", f.Source, f.Reason, f.OSCode)
	}
	return fmt.Sprintf("%s: %s", f.Source, f.Reason)
}

// NoUsableSourceError is returned by Detector.Detect when every source that
// was tried failed. Tried lists each one, in the order tried, with its
// reason. When there was nothing to try (a platform with no hardware source)
// Tried is empty and Reason is ReasonNotOnThisPlatform; otherwise Reason is
// empty. The message never contains a value read from the machine.
type NoUsableSourceError struct {
	Reason Reason
	Tried  []SourceFailure
}

// Error implements error.
func (e *NoUsableSourceError) Error() string {
	if len(e.Tried) == 0 {
		reason := e.Reason
		if reason == "" {
			reason = ReasonNotOnThisPlatform
		}
		return ErrNoUsableSource.Error() + " (" + string(reason) + ")"
	}
	parts := make([]string, len(e.Tried))
	for i, f := range e.Tried {
		parts[i] = f.String()
	}
	return ErrNoUsableSource.Error() + " (" + strings.Join(parts, "; ") + ")"
}

// Is makes errors.Is(err, ErrNoUsableSource) true.
func (e *NoUsableSourceError) Is(target error) bool { return target == ErrNoUsableSource }

// HardwareFingerprint is a detected machine fingerprint: the 64-character
// SHA-256 hex value to send as the machine fingerprint, and the source and
// strength it came from.
//
// It implements FingerprintInput. Formatting it with any fmt verb prints
// only the source and strength.
type HardwareFingerprint struct {
	value    string
	source   Source
	strength Strength
}

// Value returns the 64-character lowercase hex fingerprint.
func (h HardwareFingerprint) Value() string { return h.value }

// Source returns the label of the source the fingerprint was read from.
func (h HardwareFingerprint) Source() Source { return h.source }

// Strength returns how well the source resists cloning.
func (h HardwareFingerprint) Strength() Strength { return h.strength }

// Metadata returns the activation metadata the SDK writes for this
// fingerprint: {"fingerprint": {"scheme", "source", "strength"}}.
func (h HardwareFingerprint) Metadata() map[string]any {
	return map[string]any{metadataFingerprintKey: map[string]any{
		"scheme":   HardwareFingerprintScheme,
		"source":   string(h.source),
		"strength": string(h.strength),
	}}
}

// String renders the source and strength only.
func (h HardwareFingerprint) String() string {
	return fmt.Sprintf("HardwareFingerprint{source: %s, strength: %s}", h.source, h.strength)
}

// GoString keeps %#v as quiet as %v.
func (h HardwareFingerprint) GoString() string { return h.String() }

func (h HardwareFingerprint) fingerprintInput() (string, map[string]any) {
	return h.value, h.Metadata()
}

// FingerprintInput is a machine fingerprint together with the activation
// metadata that describes it. It is implemented by HardwareFingerprint,
// CustomFingerprint and InstallationIdentity and cannot be implemented outside
// this package.
type FingerprintInput interface {
	fingerprintInput() (value string, metadata map[string]any)
}

// CustomFingerprint is a vendor-chosen fingerprint, normally the result of
// CanonicalFingerprint. Activation records it as {"scheme": "custom"}.
type CustomFingerprint string

func (c CustomFingerprint) fingerprintInput() (string, map[string]any) {
	return string(c), map[string]any{metadataFingerprintKey: map[string]any{"scheme": customFingerprintScheme}}
}

// WithFingerprint returns a copy of opts that carries fp: Fingerprint is set
// to its value and Metadata gains the "fingerprint" entry describing it. All
// other metadata keys pass through unchanged and opts is not modified.
//
// It refuses, instead of overwriting or dropping, a caller whose Metadata
// already holds the reserved key "fingerprint" (ErrReservedMetadataKey) and a
// caller whose opts.Fingerprint is already set (ErrFingerprintInput).
func (opts CreateMachineOptions) WithFingerprint(fp FingerprintInput) (CreateMachineOptions, error) {
	if fp == nil {
		return opts, fmt.Errorf("%w: fingerprint is nil", ErrFingerprintInput)
	}
	if opts.Fingerprint != "" {
		return opts, fmt.Errorf("%w: CreateMachineOptions.Fingerprint is already set", ErrFingerprintInput)
	}
	if _, reserved := opts.Metadata[metadataFingerprintKey]; reserved {
		return opts, ErrReservedMetadataKey
	}
	value, described := fp.fingerprintInput()
	if value == "" {
		return opts, fmt.Errorf("%w: fingerprint value is empty", ErrFingerprintInput)
	}
	merged := make(map[string]any, len(opts.Metadata)+1)
	for k, v := range opts.Metadata {
		merged[k] = v
	}
	entry, _ := described[metadataFingerprintKey].(map[string]any)
	merged[metadataFingerprintKey] = maps.Clone(entry)
	opts.Metadata = merged
	opts.Fingerprint = value
	opts.stamp = &fingerprintStamp{value: value, entry: maps.Clone(entry)}
	return opts, nil
}

// fingerprintStamp binds the SDK's metadata entry to the fingerprint value it
// describes, so editing the options after WithFingerprint can neither send a
// stamp for a different fingerprint nor smuggle in a forged one.
type fingerprintStamp struct {
	entry map[string]any
	value string
}

// restamped re-validates options that went through WithFingerprint. The stamp
// is valid only for the value it was made for; a changed Fingerprint or an
// edited "fingerprint" entry is refused, and a dropped one is written again.
func (opts CreateMachineOptions) restamped() (CreateMachineOptions, error) {
	if opts.Fingerprint != opts.stamp.value {
		return opts, fmt.Errorf("%w: Fingerprint was changed after WithFingerprint; call WithFingerprint again", ErrFingerprintInput)
	}
	if v, present := opts.Metadata[metadataFingerprintKey]; present && !reflect.DeepEqual(v, opts.stamp.entry) {
		return opts, ErrReservedMetadataKey
	}
	merged := make(map[string]any, len(opts.Metadata)+1)
	for k, v := range opts.Metadata {
		merged[k] = v
	}
	merged[metadataFingerprintKey] = maps.Clone(opts.stamp.entry)
	opts.Metadata = merged
	return opts, nil
}

// stampedForCreate is what CreateMachine applies to every request: options
// that went through WithFingerprint are returned as they are; a plain string
// fingerprint is stamped {"scheme": "custom"} and a caller's own
// "fingerprint" metadata key is refused.
func (opts CreateMachineOptions) stampedForCreate() (CreateMachineOptions, error) {
	if opts.stamp != nil {
		return opts.restamped()
	}
	if _, reserved := opts.Metadata[metadataFingerprintKey]; reserved {
		return opts, ErrReservedMetadataKey
	}
	merged := make(map[string]any, len(opts.Metadata)+1)
	for k, v := range opts.Metadata {
		merged[k] = v
	}
	_, described := CustomFingerprint(opts.Fingerprint).fingerprintInput()
	merged[metadataFingerprintKey] = described[metadataFingerprintKey]
	opts.Metadata = merged
	return opts, nil
}

// Detector detects the hardware fingerprint of the machine it runs on.
//
// Detection reads local files and calls local OS APIs. It makes no network
// call and starts no process. The configuration methods return a modified
// copy, so a Detector value can be shared and reused.
//
// # Source order
//
// Without WithSources the first usable source of the platform's default
// order wins (Windows: smbios-system-uuid, smbios-serial, boot-disk-serial,
// permanent-mac; macOS: platform-uuid, smbios-serial; Linux:
// boot-disk-serial, permanent-mac), then os-machine-id when
// AllowOSInstallIDs(true). The default never depends on whether the process
// runs as root. WithSources replaces the default order: only the listed
// sources are tried, in the listed order. That is how a root Linux service
// picks smbios-system-uuid.
//
// # Blocking
//
// Detect is synchronous and takes a few milliseconds. Run it off a latency
// sensitive goroutine if that matters.
type Detector struct {
	reader      hardwareReader
	ns          string
	sources     []Source
	order       []Source
	implemented []Source
	allowOS     bool
	noOSID      bool
}

// NewDetector returns a Detector for the given namespace, which must be the
// Tamga account UUID in lowercase hyphenated form. A slug is refused: one
// application using the slug and another the UUID would split one machine
// into two seats. The namespace is validated by Detect.
func NewDetector(namespace string) Detector {
	reader, spec := platformReader()
	return Detector{ns: namespace, reader: reader, order: spec.order, implemented: spec.implemented, noOSID: spec.noOSID}
}

// WithSources pins the sources to try, in order, replacing the default
// order.
func (d Detector) WithSources(sources ...Source) Detector {
	d.sources = slices.Clone(sources)
	if d.sources == nil {
		d.sources = []Source{}
	}
	return d
}

// AllowOSInstallIDs opts in to os-machine-id, the weakest tier: an id that
// a plain disk image carries to its clone. It is refused by default.
func (d Detector) AllowOSInstallIDs(allow bool) Detector {
	d.allowOS = allow
	return d
}

// Detect returns the fingerprint of the first usable source.
//
// It returns an error matching ErrInvalidNamespace or ErrInvalidDetectOptions
// for a misuse, and a *NoUsableSourceError (matching ErrNoUsableSource) when
// every source failed. Neither message contains a value read from the
// machine.
func (d Detector) Detect() (HardwareFingerprint, error) {
	if !isLowerUUID(d.ns) {
		return HardwareFingerprint{}, ErrInvalidNamespace
	}
	order, err := d.effectiveOrder()
	if err != nil {
		return HardwareFingerprint{}, err
	}
	tried := make([]SourceFailure, 0, len(order))
	for _, src := range order {
		if !slices.Contains(d.implemented, src) {
			tried = append(tried, SourceFailure{Source: src, Reason: ReasonNotOnThisPlatform})
			continue
		}
		value, fail := d.reader.read(src)
		if fail.reason != "" {
			tried = append(tried, SourceFailure{Source: src, Reason: fail.reason, OSCode: fail.osCode})
			continue
		}
		hash, err := hardwareHash(d.ns, src, value)
		if err != nil {
			// The normaliser already drops values with control characters,
			// so this is unreachable for a conforming reader; treating the
			// source as empty keeps the error free of the raw value.
			tried = append(tried, SourceFailure{Source: src, Reason: ReasonMissing})
			continue
		}
		return HardwareFingerprint{value: hash, source: src, strength: src.Strength()}, nil
	}
	if len(tried) == 0 {
		return HardwareFingerprint{}, &NoUsableSourceError{Reason: ReasonNotOnThisPlatform, Tried: tried}
	}
	return HardwareFingerprint{}, &NoUsableSourceError{Tried: tried}
}

// hardwareHash is the v1 compute over the four labelled components of the
// hardware scheme.
func hardwareHash(ns string, src Source, value string) (string, error) {
	return CanonicalFingerprint(
		FingerprintComponent{Label: "scheme", Value: HardwareFingerprintScheme},
		FingerprintComponent{Label: "ns", Value: ns},
		FingerprintComponent{Label: "source", Value: string(src)},
		FingerprintComponent{Label: "value", Value: value},
	)
}

func (d Detector) effectiveOrder() ([]Source, error) {
	if d.sources == nil {
		order := slices.Clone(d.order)
		if d.allowOS && !d.noOSID {
			order = append(order, SourceOSMachineID)
		}
		return order, nil
	}
	if len(d.sources) == 0 {
		return nil, fmt.Errorf("%w: the pinned source list is empty", ErrInvalidDetectOptions)
	}
	seen := make(map[Source]struct{}, len(d.sources))
	for _, s := range d.sources {
		if !slices.Contains(allSources, s) {
			return nil, fmt.Errorf("%w: unknown source %q", ErrInvalidDetectOptions, string(s))
		}
		if _, dup := seen[s]; dup {
			return nil, fmt.Errorf("%w: source %q is listed twice", ErrInvalidDetectOptions, string(s))
		}
		seen[s] = struct{}{}
		if s == SourceOSMachineID && !d.allowOS {
			return nil, fmt.Errorf("%w: %q needs AllowOSInstallIDs(true)", ErrInvalidDetectOptions, string(s))
		}
	}
	return slices.Clone(d.sources), nil
}

// isLowerUUID reports whether s is a UUID in lowercase hyphenated 8-4-4-4-12
// form.
func isLowerUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// DetectOptions configures Client.DetectFingerprint. The zero value (or nil)
// means the platform's default source order without OS install ids.
type DetectOptions struct {
	// Sources pins the sources to try, in order. Nil keeps the default order.
	Sources []Source
	// AllowOSInstallIDs opts in to os-machine-id.
	AllowOSInstallIDs bool
}

// DetectFingerprint detects this machine's hardware fingerprint, namespaced
// by the client's account id. The account id must be the account UUID in
// lowercase hyphenated form; with a slug the call returns an error matching
// ErrInvalidNamespace and the caller uses NewDetector with the UUID instead.
//
// The detection is a blocking call of a few milliseconds and cannot be
// interrupted once started; ctx is checked before it begins.
func (c *Client) DetectFingerprint(ctx context.Context, opts *DetectOptions) (HardwareFingerprint, error) {
	if err := ctx.Err(); err != nil {
		return HardwareFingerprint{}, err
	}
	d := NewDetector(c.accountID)
	if opts != nil {
		d = d.AllowOSInstallIDs(opts.AllowOSInstallIDs)
		if opts.Sources != nil {
			d = d.WithSources(opts.Sources...)
		}
	}
	return d.Detect()
}

// ActivateMachineWith is ActivateMachine for a detected or custom
// fingerprint: it applies WithFingerprint to opts (setting
// CreateMachineOptions.Fingerprint and the reserved "fingerprint" metadata
// entry) and then activates. Use WithFingerprint directly for
// ActivateMachineIdempotent or CreateMachine.
func (c *Client) ActivateMachineWith(ctx context.Context, fp FingerprintInput, opts CreateMachineOptions, scope *Scope) (*Machine, *ValidationMeta, error) {
	applied, err := opts.WithFingerprint(fp)
	if err != nil {
		return nil, nil, err
	}
	return c.ActivateMachine(ctx, applied, scope)
}
