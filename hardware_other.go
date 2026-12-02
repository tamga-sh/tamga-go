//go:build !linux && !windows && !darwin

package tamga

// unsupportedReader serves platforms with no hardware reader: every source
// reports not-on-this-platform.
type unsupportedReader struct{}

func (unsupportedReader) read(Source) (string, readFailure) {
	return "", fail(ReasonNotOnThisPlatform)
}

func platformReader() (hardwareReader, []Source) {
	return unsupportedReader{}, []Source{SourceBootDiskSerial, SourcePermanentMAC}
}
