package tamga

import (
	"errors"
	"io/fs"
	"syscall"
)

// hardwareReader reads one source and returns its normalised, placeholder
// screened value. Every platform implements it; tests inject their own.
type hardwareReader interface {
	read(src Source) (string, readFailure)
}

// readFailure is the outcome of a read that produced no usable value. The
// zero value means success.
type readFailure struct {
	reason Reason
	osCode int
}

func fail(r Reason) readFailure { return readFailure{reason: r} }

// failFromErr maps an OS error onto exactly one Reason. The error text is
// never kept: it can contain a path, and only the numeric code is carried.
func failFromErr(err error) readFailure {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return fail(ReasonPermissionDenied)
	case errors.Is(err, fs.ErrNotExist):
		return fail(ReasonMissing)
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return readFailure{reason: ReasonIOError, osCode: int(errno)}
	}
	return fail(ReasonIOError)
}

// reasonAbsent marks a candidate that does not exist (a missing file, an
// absent udev key). It never leaves this package: ordered fallback skips it.
const reasonAbsent Reason = "absent"

func absent() readFailure { return fail(reasonAbsent) }

// candidate is one place a source may be read from.
type candidate func() (string, readFailure)

// firstUsable is the ordered fallback within one source: absent candidates
// are skipped, the first existing candidate whose value is usable (not empty,
// not a placeholder) wins, and if none is usable the reason is the first
// existing candidate's, or missing when no candidate exists.
func firstUsable(candidates ...candidate) (string, readFailure) {
	var first readFailure
	for _, c := range candidates {
		value, f := c()
		if f.reason == reasonAbsent {
			continue
		}
		if f.reason == "" {
			value, f = screen(value)
		}
		if f.reason == "" {
			return value, readFailure{}
		}
		if first.reason == "" {
			first = f
		}
	}
	if first.reason == "" {
		return "", fail(ReasonMissing)
	}
	return "", first
}

// screen turns an empty value into missing and a placeholder into
// placeholder.
func screen(value string) (string, readFailure) {
	if value == "" {
		return "", fail(ReasonMissing)
	}
	if isPlaceholder(value) {
		return "", fail(ReasonPlaceholder)
	}
	return value, readFailure{}
}

// textSourceValue normalises the raw bytes of a text source. Bytes the
// normaliser refuses give missing; the bytes themselves never reach a result.
func textSourceValue(raw []byte, norm func([]byte) (string, bool)) (string, readFailure) {
	value, ok := norm(raw)
	if !ok {
		return "", fail(ReasonMissing)
	}
	return value, readFailure{}
}

// wipe zeroes a buffer that held a raw value.
func wipe(b []byte) { clear(b) }
