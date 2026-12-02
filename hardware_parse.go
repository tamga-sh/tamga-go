package tamga

// PENDING-VECTORS: every function in this file is a signature-only stub.
// The parsers, normalisers and the placeholder list are written from the
// shared vectors (docs/plans/2026-12-02-hardware-fingerprint/vectors/), not
// from a reading of the contract, and are filled in once the vectors are
// frozen. Nothing here is a statement about the rules.

// smbiosResult holds what the SMBIOS walker extracted. Each value is
// normalised; a zero reason means the value is usable.
type smbiosResult struct {
	systemUUID, systemSerial, boardSerial string
	systemUUIDFail, systemSerialFail      readFailure
	boardSerialFail                       readFailure
}

func parseSMBIOS(table []byte, major, minor int) smbiosResult {
	_, _, _ = table, major, minor
	missing := fail(ReasonMissing)
	return smbiosResult{systemUUIDFail: missing, systemSerialFail: missing, boardSerialFail: missing}
}

func parseUdevSerial(text []byte) (string, Reason) {
	_ = text
	return "", ReasonMissing
}

func normaliseUUID(s string) (string, bool)   { return "", false }
func normaliseSerial(s string) (string, bool) { return "", false }
func normaliseMAC(s string) (string, bool)    { return "", false }
func normaliseMachineID(s string) string      { return "" }

func isPlaceholder(src Source, value string) bool { _, _ = src, value; return false }
