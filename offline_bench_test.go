package tamga_test

import "testing"

// BenchmarkOffline_VerifyInstalled measures what the README quotes as the cost
// of one VerifyInstalled call: the bundle signature, the licence and machine
// file signatures and two AES-GCM decryptions, all repeated on every call.
func BenchmarkOffline_VerifyInstalled(b *testing.B) {
	h := newHarness(b)
	h.install(longLived)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := h.act.VerifyInstalled(); err != nil {
			b.Fatal(err)
		}
	}
}
