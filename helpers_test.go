// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	dsnetbzip2 "github.com/dsnet/compress/bzip2"
	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"

	"pxy.se/go/initrd/cpio"
	"pxy.se/go/initrd/internal/testtools"
	"pxy.se/go/initrd/lzo"
)

// archive returns a cpio archive of files with the given names and contents.
func archive(t testing.TB, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := cpio.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		e := cpio.Entry{Name: files[i], Mode: 0o100644, Nlink: 1, Size: int64(len(files[i+1])), Inode: uint32(i + 1)}
		if err := w.WriteHeader(&e); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type fullEntry struct {
	e    cpio.Entry
	data string
}

// rawArchive returns a cpio archive of the given entries, as they are but
// for their sizes, and links (of 1 if 0).
func rawArchive(t testing.TB, list ...fullEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := cpio.NewWriter(&b)
	for _, x := range list {
		e := x.e
		e.Size = int64(len(x.data))
		if e.Nlink == 0 {
			e.Nlink = 1
		}
		if err := w.WriteHeader(&e); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(x.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipped(t testing.TB, data []byte) []byte {
	return compressed(t, "gzip", data)
}

// compressed returns the given data compressed with the given compression,
// as Linux takes it: lz4 of the legacy format, xz with CRC32 checks, and
// lzma with an end marker.
func compressed(t testing.TB, compression string, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	var err error
	switch compression {
	case "bzip2":
		w, err = dsnetbzip2.NewWriter(&b, nil)
	case "gzip":
		w = gzip.NewWriter(&b)
	case "lz4":
		zw := lz4.NewWriter(&b)
		err = zw.Apply(lz4.LegacyOption(true))
		w = zw
	case "lzo":
		w = lzo.NewWriter(&b)
	case "lzma":
		w, err = lzma.NewWriter(&b)
	case "xz":
		w, err = xz.WriterConfig{CheckSum: xz.CRC32}.NewWriter(&b)
	case "zstd":
		w, err = zstd.NewWriter(&b)
	default:
		t.Fatalf("no writer of %s", compression)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// memTemp is a Temp in memory.
type memTemp struct {
	b []byte
}

func (m *memTemp) Write(p []byte) (int, error) {
	m.b = append(m.b, p...)
	return len(p), nil
}

func (m *memTemp) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(m.b)) {
		return 0, io.EOF
	}
	n := copy(p, m.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func newMemTemp() (Temp, error) { return &memTemp{}, nil }

// read reads the initrd of the given data, joined, with temporaries in
// memory.
func read(data ...[]byte) (*Initrd, error) {
	b := bytes.Join(data, nil)
	return Read(context.Background(), bytes.NewReader(b), int64(len(b)), newMemTemp)
}

// mustRead is read failing the test on errors.
func mustRead(t *testing.T, data ...[]byte) *Initrd {
	t.Helper()
	i, err := read(data...)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// names returns the names and contents of all entries of the initrd.
func names(t *testing.T, i *Initrd) []string {
	t.Helper()
	var got []string
	for _, a := range i.Archives() {
		for _, e := range a.Entries {
			data, err := io.ReadAll(a.CheckedData(&e))
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, e.Name+"="+string(data))
		}
	}
	return got
}

// run runs the shell command in dir with the given input, and returns its
// output, or skips the test if a command of it isn't installed.
func run(t *testing.T, dir string, input []byte, command string) []byte {
	t.Helper()
	for _, c := range strings.Split(command, "|") {
		testtools.Need(t, strings.Fields(c)[0])
	}
	cmd := exec.Command("sh", "-c", command)
	cmd.Dir, cmd.Stdin = dir, bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v: %s", command, err, stderr.String())
	}
	return out
}

// randomFiles writes n files of random data into a new directory, and
// returns it.
func randomFiles(t *testing.T, n, size int) string {
	t.Helper()
	dir := t.TempDir()
	for i := range n {
		data := make([]byte, size)
		rand.Read(data)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("r%d", i)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
