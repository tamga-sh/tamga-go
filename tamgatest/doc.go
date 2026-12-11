// Package tamgatest builds signed Tamga artefacts for an application's own
// tests: a throwaway ML-DSA-87 key, and the licence files, machine files,
// offline proofs, signed validation responses and signing-key sets that the
// real server would produce for it.
//
// Every signature Tamga issues is ML-DSA-87 with a FIPS 204 context string
// per format, so a test cannot simply sign a fixture with some other key
// type. This package does the signing, in exactly the server's wire format,
// so that what it builds passes the SDK's own public verifiers
// ([tamga.LicenseFile.Verify], [tamga.MachineFile.Verify],
// [tamga.VerifyLicenseAndMachine], [tamga.VerifyOfflineProofV3] and a
// [tamga.Client] configured with [tamga.WithResponseSigning]).
//
// # Test only
//
// This package is for tests. It generates private keys, signs with them and
// puts no restriction on what it signs, which is the opposite of what a
// production build wants. Import it only from _test.go files or from test
// helpers that no shipped binary links.
//
//   - Never embed a test key, or its public half, in a shipped build: a
//     verifier that trusts it accepts every file anyone signs with it.
//   - Never use it with real licence keys, fingerprints or customer data.
//   - Nothing here can import another private key: the only keys are
//     [GenerateKey] and [KeyFromSeed]. A Key never prints its key material.
//
// The SDK's production verification code does not depend on this package.
package tamgatest
