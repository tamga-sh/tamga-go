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

// candidate is one place a source may be read from.
type candidate func() (string, readFailure)

// firstUsable returns the value of the first candidate that yields one. If
// none does it reports the first candidate's failure.
func firstUsable(src Source, candidates ...candidate) (string, readFailure) {
	var first readFailure
	for i, c := range candidates {
		value, f := c()
		if f.reason == "" {
			value, f = screen(src, value)
		}
		if f.reason == "" {
			return value, readFailure{}
		}
		if i == 0 {
			first = f
		}
	}
	return "", first
}

// screen turns an empty value into missing and a placeholder into
// placeholder.
func screen(src Source, value string) (string, readFailure) {
	if value == "" {
		return "", fail(ReasonMissing)
	}
	if isPlaceholder(src, value) {
		return "", fail(ReasonPlaceholder)
	}
	return value, readFailure{}
}

// wipe zeroes a buffer that held a raw value.
func wipe(b []byte) { clear(b) }
