package tamga

import (
	"encoding/json"
	"fmt"
	"log/slog"
)

// secretString holds the licence key inside the activator and the state sealer.
// Every way of rendering it (fmt with any verb, encoding/json, encoding/text,
// log/slog) prints [REDACTED]; the only way to the value is reveal.
type secretString string

func (secretString) String() string   { return redactedKey }
func (secretString) GoString() string { return redactedKey }

// Format implements fmt.Formatter so no verb can print the value.
func (secretString) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, redactedKey) }

// LogValue implements slog.LogValuer.
func (secretString) LogValue() slog.Value { return slog.StringValue(redactedKey) }

// MarshalJSON implements json.Marshaler.
func (secretString) MarshalJSON() ([]byte, error) { return json.Marshal(redactedKey) }

// MarshalText implements encoding.TextMarshaler.
func (secretString) MarshalText() ([]byte, error) { return []byte(redactedKey), nil }

func (s secretString) reveal() string { return string(s) }

// noCopy makes `go vet` (copylocks) reject a copy of the struct that embeds it.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
