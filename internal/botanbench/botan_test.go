// Package botanbench makes Botan's `botan speed Twofish` readable as Go
// benchmarks, so abbench can interleave it with this module's own
// BenchmarkEncrypt / BenchmarkDecrypt and benchstat can compare them.
//
// Each benchmark runs `botan speed` once (a Botan figure is a rate over its own
// --msec window, not a per-iteration time) and reports ns/op for one 1024-byte
// buffer, the same unit as this module's benchmarks. Run it with
//
//	go test -c ./internal/botanbench && ./botanbench.test -test.bench .
package botanbench

import (
	"flag"
	"testing"

	"github.com/go-encryptions/blocktest/botanbench"
)

// This module's published figures use a one-second window, twice the shared
// harness's default; -botan.msec still overrides it.
func init() {
	if err := flag.Set("botan.msec", "1000"); err != nil {
		panic(err)
	}
}

var speed = botanbench.New("Twofish", 1024)

func BenchmarkEncrypt(b *testing.B) { speed.Encrypt(b) }
func BenchmarkDecrypt(b *testing.B) { speed.Decrypt(b) }
