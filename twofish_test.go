package twofish

import (
	"bytes"
	"testing"

	"github.com/go-encryptions/blocktest"
)

// checkVectors requires path to hold exactly want vectors and all of them to
// pass.
func checkVectors(t *testing.T, path string, want int) {
	t.Helper()
	if n := blocktest.CheckVectors(t, NewCipher, path, want); n != want {
		t.Fatalf("%s: %d vectors parsed, want exactly %d", path, n, want)
	}
}

// The reference implementation's known-answer tests (twofish-kat.zip of the
// designers): ecb_tbl (tables and MDS), ecb_vk (variable key), ecb_vt
// (variable plaintext); 147, 576 and 384 vectors over the three key sizes.
func TestKATTables(t *testing.T)      { checkVectors(t, "testdata/kat/ecb_tbl.txt", 147) }
func TestKATVariableKey(t *testing.T) { checkVectors(t, "testdata/kat/ecb_vk.txt", 576) }
func TestKATVariableText(t *testing.T) {
	checkVectors(t, "testdata/kat/ecb_vt.txt", 384)
}

// Botan's src/tests/data/block/twofish.vec.
func TestBotanVectors(t *testing.T) { checkVectors(t, "testdata/botan-twofish.vec", 723) }

// Differential corpus produced by internal/genbotan from the installed
// `botan cipher` (Twofish/CBC/NoPadding with a zero IV on one block).
func TestBotanDifferential(t *testing.T) { checkVectors(t, "testdata/botan-diff.vec", 600) }

// The Monte Carlo tests of the reference KATs: per key size, 400 outer
// iterations of 10000 chained encryptions (or decryptions) each, the key of the
// next iteration being the key XOR the last 16, 24 or 32 bytes of ciphertext
// (of the plaintext, for decryption) made of the last two outputs.
func monteCarlo(t *testing.T, path string, dec bool) {
	t.Helper()
	type rec struct{ key, pt, ct []byte }
	var recs []rec
	var cur rec
	blocktest.Scan(t, path, func(name string, b []byte) {
		switch name {
		case "KEY":
			cur = rec{key: b}
		case "PT":
			cur.pt = b
			if dec {
				recs = append(recs, cur)
			}
		case "CT":
			cur.ct = b
			if !dec {
				recs = append(recs, cur)
			}
		}
	})
	if len(recs) != 1200 {
		t.Fatalf("%d records, want 1200", len(recs))
	}
	iters := 400
	if testing.Short() {
		iters = 10
	}
	for ks := 0; ks < 3; ks++ {
		keyLen := 16 + 8*ks
		in := make([]byte, 16) // the input of the first call: all zero
		var last []byte
		key := make([]byte, keyLen)
		for i := 0; i < iters; i++ {
			r := recs[400*ks+i]
			if !bytes.Equal(r.key, key) {
				t.Fatalf("size %d I=%d: key %x, want %x", keyLen, i, key, r.key)
			}
			c, err := NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			buf := append([]byte(nil), in...)
			for j := 0; j < 10000; j++ {
				if dec {
					c.Decrypt(buf, buf)
				} else {
					c.Encrypt(buf, buf)
				}
				if j == 9998 {
					last = append(last[:0], buf...)
				}
			}
			// last holds the output of call 9999, buf that of call 10000.
			want := r.ct
			if dec {
				want = r.pt
			}
			if !bytes.Equal(buf, want) {
				t.Fatalf("size %d I=%d: got %x, want %x", keyLen, i, buf, want)
			}
			// New key: key ^ (tail of the second-to-last output || last output).
			tail := append(append([]byte(nil), last...), buf...)
			tail = tail[len(tail)-keyLen:]
			for k := range key {
				key[k] ^= tail[k]
			}
			in = buf
		}
	}
}

func TestMonteCarloEncrypt(t *testing.T) { monteCarlo(t, "testdata/kat/ecb_e_m.txt", false) }
func TestMonteCarloDecrypt(t *testing.T) { monteCarlo(t, "testdata/kat/ecb_d_m.txt", true) }

func TestKeySize(t *testing.T) {
	blocktest.KeySizes[KeySizeError](t, NewCipher, 64, 16, 24, 32)
}

func TestPanics(t *testing.T) {
	c, _ := NewCipher(make([]byte, 16))
	blocktest.Panics(t, c)
}

// EncryptBlocks and DecryptBlocks must equal block-by-block Encrypt and
// Decrypt for every length around the 4-block batch, for every key size, out
// of place and in place.
func TestBlocks(t *testing.T) {
	blocktest.Blocks(t, NewCipher, 11, 16, 24, 32)
}

func TestBlocksPanics(t *testing.T) {
	c, _ := NewCipher(make([]byte, 16))
	blocktest.BlocksPanics(t, blocktest.AsBlocks(t, c))
}

func TestInPlace(t *testing.T) {
	c, _ := NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	blocktest.InPlace(t, c)
}

func FuzzRoundTrip(f *testing.F) {
	f.Add(make([]byte, 16), make([]byte, 16))
	f.Add(make([]byte, 24), []byte("0123456789abcdef"))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xa5}, 16))
	// 11 blocks: two 4-block batches and a 3-block tail, so a plain `go test`
	// reaches the batched lanes.
	long := make([]byte, 176)
	for i := range long {
		long[i] = byte(i*13 + 5)
	}
	f.Add(bytes.Repeat([]byte{0x3c}, 32), long)
	f.Fuzz(func(t *testing.T, key, block []byte) {
		c, err := NewCipher(key)
		if n := len(key); n != 16 && n != 24 && n != 32 {
			if err == nil {
				t.Fatal("bad key accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		// The batched path against block-by-block, on 0..11 fuzzed blocks.
		n := min(len(block)/16, 11)
		blocktest.CheckBlocks(t, blocktest.AsBlocks(t, c), block[:16*n])
		if len(block) >= 16 {
			blocktest.RoundTrip(t, c, block)
		}
	})
}

func benchBlock(b *testing.B, dec bool) {
	c, _ := NewCipher(bytes.Repeat([]byte{7}, 32))
	blocktest.BenchBlock(b, c, 1024, dec)
}

// benchBlocks is the shape of `botan speed`: one 1 KiB buffer, 64 blocks per
// call, ECB-style.
func benchBlocks(b *testing.B, dec bool) {
	c, _ := NewCipher(bytes.Repeat([]byte{7}, 32))
	blocktest.BenchBlocks(b, blocktest.AsBlocks(b, c), 1024, dec)
}

func BenchmarkEncrypt(b *testing.B)       { benchBlock(b, false) }
func BenchmarkDecrypt(b *testing.B)       { benchBlock(b, true) }
func BenchmarkEncryptBlocks(b *testing.B) { benchBlocks(b, false) }
func BenchmarkDecryptBlocks(b *testing.B) { benchBlocks(b, true) }
