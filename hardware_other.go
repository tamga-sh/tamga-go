//go:build !(linux && !android) && !windows && !(darwin && !ios)

package tamga

// unsupportedReader serves platforms with no hardware reader. Its spec has no
// implemented source, so Detect never calls it.
type unsupportedReader struct{}

func (unsupportedReader) read(Source) (string, readFailure) {
	return "", fail(ReasonNotOnThisPlatform)
}

func platformReader() (hardwareReader, platformSpec) {
	return unsupportedReader{}, specFor("other")
}
