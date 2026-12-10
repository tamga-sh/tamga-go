package tamga

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// response_envelope.go parses the body of a signed validation reply:
//
//	{"meta":{"signed":{"body":"…","content_digest":"…","signature_input":"…","signature":"…"}}}
//
// strictly. The four strings are the only members at every level and no key
// may repeat: a relay must not be able to put an unsigned `data` or
// `meta.valid` beside a genuine envelope and have a lenient reader pick it up.

// signedEnvelope is the meta.signed object of a signed reply.
type signedEnvelope struct {
	Body           string
	ContentDigest  string
	SignatureInput string
	Signature      string
}

// jsonMember is one member of a JSON object, in document order. Keys may
// repeat; callers decide whether that is allowed.
type jsonMember struct {
	Key   string
	Value json.RawMessage
}

var errNotJSONObject = errors.New("not a JSON object")

// objectMembers decodes raw as exactly one JSON object and returns its
// members in order, duplicates included. Trailing data is an error.
func objectMembers(raw []byte) ([]jsonMember, error) {
	return readObjectMembers(raw, false)
}

// readObjectMembers is objectMembers; allowTrailing accepts data after the
// object, for looksSigned, which must classify a body before rejecting it.
func readObjectMembers(raw []byte, allowTrailing bool) ([]jsonMember, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errNotJSONObject
	}
	var members []jsonMember
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errNotJSONObject
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		members = append(members, jsonMember{Key: key, Value: value})
	}
	if _, err := dec.Token(); err != nil { // the closing '}'
		return nil, err
	}
	if allowTrailing {
		return members, nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON object")
	}
	return members, nil
}

// looksSigned reports whether raw is a JSON object with a "meta" member that
// itself has a "signed" member, anywhere among repeated keys. Such a body is
// an attempt at a signed reply and must then pass parseSignedEnvelope; any
// other body is an unsigned reply. Data after the first object does not
// change the classification, so it cannot turn a signed reply into an
// unsigned one.
func looksSigned(raw []byte) bool {
	top, err := readObjectMembers(raw, true)
	if err != nil {
		return false
	}
	for _, m := range top {
		if m.Key != "meta" {
			continue
		}
		meta, err := objectMembers(m.Value)
		if err != nil {
			continue
		}
		for _, mm := range meta {
			if mm.Key == "signed" {
				return true
			}
		}
	}
	return false
}

// soleMember requires raw to be an object with exactly one member, named key,
// and returns its value.
func soleMember(raw []byte, key string) (json.RawMessage, error) {
	members, err := objectMembers(raw)
	if err != nil {
		return nil, err
	}
	if len(members) != 1 || members[0].Key != key {
		return nil, fmt.Errorf("want exactly one member %q", key)
	}
	return members[0].Value, nil
}

// parseSignedEnvelope parses a signed reply body strictly (sdk.md §2a step 1).
func parseSignedEnvelope(raw []byte) (signedEnvelope, error) {
	var env signedEnvelope
	meta, err := soleMember(raw, "meta")
	if err != nil {
		return env, fmt.Errorf("top level: %w", err)
	}
	signed, err := soleMember(meta, "signed")
	if err != nil {
		return env, fmt.Errorf("meta: %w", err)
	}
	members, err := objectMembers(signed)
	if err != nil {
		return env, fmt.Errorf("meta.signed: %w", err)
	}
	targets := map[string]*string{
		"body":            &env.Body,
		"content_digest":  &env.ContentDigest,
		"signature_input": &env.SignatureInput,
		"signature":       &env.Signature,
	}
	if len(members) != len(targets) {
		return env, fmt.Errorf("meta.signed has %d members, want exactly %d", len(members), len(targets))
	}
	seen := make(map[string]bool, len(members))
	for _, m := range members {
		dst, ok := targets[m.Key]
		if !ok {
			return env, fmt.Errorf("meta.signed has an unknown member %q", m.Key)
		}
		if seen[m.Key] {
			return env, fmt.Errorf("meta.signed repeats %q", m.Key)
		}
		seen[m.Key] = true
		if len(m.Value) == 0 || m.Value[0] != '"' {
			return env, fmt.Errorf("meta.signed.%s is not a string", m.Key)
		}
		if err := json.Unmarshal(m.Value, dst); err != nil {
			return env, fmt.Errorf("meta.signed.%s: %w", m.Key, err)
		}
	}
	return env, nil
}
