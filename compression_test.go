// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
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

// TestNewReader checks that the start of each compression's stream is read
// as it is, without the rest of the stream, of more than an lz4 block.
func TestNewReader(t *testing.T) {
	for _, compression := range Compressions() {
		t.Run(compression, func(t *testing.T) {
			// Of incompressible data, of more than lz4's legacy blocks, and
			// lzma's dictionary, which its reader fills before giving any,
			// of 8 MiB.
			data := make([]byte, 1<<20)
			if compression == "lz4" || compression == "lzma" {
				data = make([]byte, 9<<20)
			}
			rand.Read(data)
			stream := compressed(t, compression, data)
			z, err := NewReader(bytes.NewReader(stream[:len(stream)*9/10]), compression)
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			start := make([]byte, 100)
			if _, err := io.ReadFull(z, start); err != nil || !bytes.Equal(start, data[:100]) {
				t.Errorf("got %q, %v", start, err)
			}
		})
	}
	if _, err := NewReader(bytes.NewReader(nil), "foo"); err == nil {
		t.Error("foo: got no error")
	}
}

func TestDecompressUnsupported(t *testing.T) {
	_, err := Decompress(context.Background(), bytes.NewReader(nil), 0, 0, "foo", &bytes.Buffer{})
	if u, ok := errors.AsType[*UnsupportedError](err); !ok || u.Compression != "foo" {
		t.Errorf("got %v", err)
	}
}
