// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
)

// TestDecompressEnd checks that decompressing finds the exact end of each
// compression's stream, which is where the next part of an initrd starts.
func TestDecompressEnd(t *testing.T) {
	// Incompressible data too, as that's stored differently by some.
	data := bytes.Repeat([]byte("initrd "), 100000)
	random := make([]byte, 300000)
	rand.Read(random)
	data = append(data, random...)

	for _, compression := range Compressions() {
		t.Run(compression, func(t *testing.T) {
			stream := compressed(t, compression, data)
			if typ, _, err := Identify(bytes.NewReader(stream), int64(len(stream)), 0); err != nil || typ != compression {
				t.Fatalf("identified as %q, %v", typ, err)
			}
			// Followed by the start of an uncompressed archive, and the
			// stream again (as when compressed in parallel).
			following := []byte("070701")
			if compression == "lz4" {
				// lz4 can only be followed by zero padding.
				following = make([]byte, 8)
			}
			files := [][]byte{
				stream,
				append(append(append([]byte{}, stream...), following...), stream...),
			}
			if compression != "lz4" {
				// Directly followed by another stream (lz4 legacy streams
				// would continue).
				files = append(files, append(append([]byte{}, stream...), stream...))
			}
			for _, file := range files {
				var out bytes.Buffer
				end, err := Decompress(context.Background(), bytes.NewReader(file), int64(len(file)), 0, compression, &out)
				if err != nil {
					t.Fatal(err)
				}
				if end != int64(len(stream)) {
					t.Errorf("end at %d, want %d", end, len(stream))
				}
				if !bytes.Equal(out.Bytes(), data) {
					t.Errorf("decompressed %d bytes, want %d", out.Len(), len(data))
				}
			}

			truncated := stream[:len(stream)-1]
			if _, err := Decompress(context.Background(), bytes.NewReader(truncated), int64(len(truncated)), 0, compression, &bytes.Buffer{}); err == nil {
				t.Error("truncated stream decompressed")
			}
		})
	}
}

func TestDecompressUnsupported(t *testing.T) {
	_, err := Decompress(context.Background(), bytes.NewReader(nil), 0, 0, "foo", &bytes.Buffer{})
	if u, ok := errors.AsType[*UnsupportedError](err); !ok || u.Compression != "foo" {
		t.Errorf("got %v", err)
	}
}
