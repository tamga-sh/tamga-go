//go:build !linux && !windows && !darwin

package tamga

// unsupportedReader serves platforms with no hardware reader: the default
// order is empty, so nothing is tried and Detect reports not-on-this-platform
// itself; a pinned source reports not-on-this-platform.
type unsupportedReader struct{}

func (unsupportedReader) read(Source) (string, readFailure) {
	return "", fail(ReasonNotOnThisPlatform)
}

func platformReader() (hardwareReader, []Source) {
	return unsupportedReader{}, nil
}
