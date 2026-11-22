// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package lzo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"pxy.se/go/initrd/internal/testtools"
)

// testData returns data of various kinds and sizes.
func testData() map[string][]byte {
	rng := rand.New(rand.NewPCG(1, 2))
	random := make([]byte, 600*1024)
	for i := range random {
		random[i] = byte(rng.Uint32())
	}
	var text bytes.Buffer
	for i := range 200000 {
		fmt.Fprintf(&text, "line %d\n", i)
	}
	// Text with random bytes and zero runs, to have matches of all kinds.
	mixed := bytes.Clone(text.Bytes())
	for i := 0; i < len(mixed)-1000; i += 1 + rng.IntN(5000) {
		switch rng.IntN(3) {
		case 0:
			copy(mixed[i:], random[:rng.IntN(300)])
		case 1:
			copy(mixed[i:], make([]byte, rng.IntN(1000)))
		}
	}
	return map[string][]byte{
		"empty":  nil,
		"small":  []byte("linux"),
		"text":   text.Bytes(),
		"mixed":  mixed,
		"random": random,
		"zeros":  make([]byte, 1<<20+1),
	}
}

func compress(t testing.TB, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func decompress(data []byte) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestRoundTrip(t *testing.T) {
	for name, data := range testData() {
		t.Run(name, func(t *testing.T) {
			got, err := decompress(compress(t, data))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Errorf("got %d bytes, want %d", len(got), len(data))
			}
		})
	}
}

func TestCompressRatio(t *testing.T) {
	data := testData()
	for name, max := range map[string]float64{"text": 0.6, "zeros": 0.01, "random": 1.001} {
		if ratio := float64(len(compress(t, data[name]))) / float64(len(data[name])); ratio > max {
			t.Errorf("%s: ratio %.3f, want at most %.3f", name, ratio, max)
		}
	}
}

func lzop(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("lzop", args...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		var stderr []byte
		if e, ok := errors.AsType[*exec.ExitError](err); ok {
			stderr = e.Stderr
		}
		t.Fatalf("lzop %v: %v: %s", args, err, stderr)
	}
	return out
}

// TestLzop checks that lzop reads what's written, and that what lzop writes
// is read, with all its options affecting the format.
func TestLzop(t *testing.T) {
	testtools.Need(t, "lzop")
	for name, data := range testData() {
		t.Run(name, func(t *testing.T) {
			compressed := compress(t, data)
			lzop(t, compressed, "-t")
			if got := lzop(t, compressed, "-dc"); !bytes.Equal(got, data) {
				t.Errorf("lzop decompressed %d bytes, want %d", len(got), len(data))
			}

			for _, args := range [][]string{{"-1"}, {"-3"}, {"-9"}, {"--crc32"}, {"--no-checksum"}} {
				got, err := decompress(lzop(t, data, append(args, "-c")...))
				if err != nil {
					t.Fatalf("lzop %v: %v", args, err)
				}
				if !bytes.Equal(got, data) {
					t.Errorf("lzop %v: got %d bytes, want %d", args, len(got), len(data))
				}
			}
		})
	}

	// A file, with its name in the header.
	name := filepath.Join(t.TempDir(), "file name")
	data := testData()["mixed"]
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("lzop", name).Run(); err != nil {
		t.Fatal(err)
	}
	compressed, err := os.ReadFile(name + ".lzo")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decompress(compressed); err != nil || !bytes.Equal(got, data) {
		t.Errorf("file: got %d bytes, %v", len(got), err)
	}
}

// TestReadAllFields checks reading data with all checksums and an extra
// field, which lzop doesn't write.
func TestReadAllFields(t *testing.T) {
	data := testData()["mixed"][:100000]
	flags := uint32(flagOSUnix | flagAdler32D | flagCRC32D | flagAdler32C | flagCRC32C | flagExtraField | flagHeaderCRC)
	h := binary.BigEndian.AppendUint16(nil, version)
	h = binary.BigEndian.AppendUint16(h, libVersion)
	h = binary.BigEndian.AppendUint16(h, versionNeeded)
	h = append(h, methodLZO1X1, level)
	h = binary.BigEndian.AppendUint32(h, flags)
	h = append(h, make([]byte, 12)...)
	h = append(h, 4, 'n', 'a', 'm', 'e')
	h = binary.BigEndian.AppendUint32(h, crc32.ChecksumIEEE(h))
	// The extra field.
	h = binary.BigEndian.AppendUint32(h, 3)
	h = append(h, 1, 2, 3, 0, 0, 0, 0)
	b := append(bytes.Clone(Magic), h...)

	for _, block := range [][]byte{data[:50000], data[50000:]} {
		compressed := compress1x(block)
		b = binary.BigEndian.AppendUint32(b, uint32(len(block)))
		b = binary.BigEndian.AppendUint32(b, uint32(len(compressed)))
		b = binary.BigEndian.AppendUint32(b, adler32.Checksum(block))
		b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(block))
		b = binary.BigEndian.AppendUint32(b, adler32.Checksum(compressed))
		b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(compressed))
		b = append(b, compressed...)
	}
	b = append(b, 0, 0, 0, 0)

	if got, err := decompress(b); err != nil || !bytes.Equal(got, data) {
		t.Errorf("got %d bytes, %v", len(got), err)
	}
}

// TestReadExact checks that the reader reads no more than the data from an
// io.ByteReader, so that the end of the data is known.
func TestReadExact(t *testing.T) {
	compressed := compress(t, testData()["mixed"])
	r := bytes.NewReader(append(bytes.Clone(compressed), "following"...))
	z, err := NewReader(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, z); err != nil {
		t.Fatal(err)
	}
	if rest, _ := io.ReadAll(r); string(rest) != "following" {
		t.Errorf("left %q", rest)
	}
}

func TestReadErrors(t *testing.T) {
	compressed := compress(t, testData()["mixed"][:300000])
	for i := range len(compressed) {
		// Everywhere in the headers, and some places in the data.
		if i > 100 && i%97 != 0 && i < len(compressed)-100 {
			continue
		}
		if _, err := decompress(compressed[:i]); err == nil {
			t.Fatalf("truncated at %d: no error", i)
		}
		// Every corruption is caught by a checksum (or the decompressor).
		corrupt := bytes.Clone(compressed)
		corrupt[i] ^= 0x10
		if _, err := decompress(corrupt); err == nil {
			t.Errorf("corrupt at %d: no error", i)
		}
	}
}

func FuzzReader(f *testing.F) {
	f.Add(compress(f, []byte("linux linux linux linux linux")))
	f.Add(compress(f, testData()["mixed"][:5000]))
	f.Fuzz(func(t *testing.T, data []byte) {
		decompress(data)
	})
}

func FuzzDecompress1x(f *testing.F) {
	f.Add(compress1x(testData()["mixed"][:5000]), 5000)
	f.Fuzz(func(t *testing.T, data []byte, n int) {
		if n < 0 || n > 1<<20 {
			return
		}
		decompress1x(make([]byte, n), data)
	})
}

func FuzzCompress1x(f *testing.F) {
	f.Add(testData()["mixed"][:5000])
	f.Fuzz(func(t *testing.T, data []byte) {
		compressed := compress1x(data)
		if len(compressed) > maxCompressedSize(len(data)) {
			t.Fatalf("compressed %d bytes to %d", len(data), len(compressed))
		}
		out := make([]byte, len(data))
		n, consumed, err := decompress1x(out, compressed)
		if err != nil || n != len(data) || consumed != len(compressed) || !bytes.Equal(out, data) {
			t.Fatalf("round trip failed: %v", err)
		}
	})
}
