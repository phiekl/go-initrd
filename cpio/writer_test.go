// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package cpio

import (
	"bytes"
	"errors"
	"testing"
)

func TestWriteRead(t *testing.T) {
	entries := []struct {
		e    Entry
		data string
	}{
		{Entry{Name: ".", Mode: 0o40755, Nlink: 2, Inode: 1}, ""},
		{Entry{Name: "file", Mode: 0o104755, UID: 1000, GID: 6, Nlink: 1, Mtime: 1700000000, Inode: 2}, "content"},
		{Entry{Name: "odd name", Mode: 0o100644, Nlink: 1, Inode: 3}, "x"},
		{Entry{Name: "dev/null", Mode: 0o20666, Nlink: 1, RdevMajor: 1, RdevMinor: 3, Inode: 4}, ""},
		{Entry{Name: "link", Mode: 0o120777, Nlink: 1, Inode: 5}, "file"},
	}

	var b bytes.Buffer
	w := NewWriter(&b)
	for _, x := range entries {
		e := x.e
		e.Size = int64(len(x.data))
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
	if b.Len()%BlockSize != 0 {
		t.Errorf("archive of %d bytes isn't padded to %d", b.Len(), BlockSize)
	}

	a, err := Read(bytes.NewReader(b.Bytes()), int64(b.Len()), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Entries) != len(entries) {
		t.Fatalf("got %d entries", len(a.Entries))
	}
	for i, x := range entries {
		got := a.Entries[i]
		data, _ := a.ReadAll(&got)
		got.DataOffset, got.Size = 0, 0
		if got != x.e || string(data) != x.data {
			t.Errorf("entry %d: got %+v %q, want %+v %q", i, got, data, x.e, x.data)
		}
	}
}

func TestWriteErrors(t *testing.T) {
	w := NewWriter(&bytes.Buffer{})
	if err := w.WriteHeader(&Entry{Name: "f", Mode: 0o100644, Size: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("toolong")); !errors.Is(err, ErrWriteTooLong) {
		t.Errorf("got %v", err)
	}
	if err := w.WriteHeader(&Entry{Name: "g"}); err == nil {
		t.Error("missing data not detected")
	}
}

func TestWriteHeaderRange(t *testing.T) {
	for _, e := range []Entry{
		{Name: "big", Mode: 0o100644, Size: 1 << 32},
		{Name: "old", Mode: 0o100644, Mtime: -1},
		{Name: "new", Mode: 0o100644, Mtime: 1 << 32},
	} {
		var b bytes.Buffer
		if err := NewWriter(&b).WriteHeader(&e); err == nil || b.Len() != 0 {
			t.Errorf("%s: got %v, %d bytes written", e.Name, err, b.Len())
		}
	}
	e := Entry{Name: "max", Mode: 0o100644, Mtime: 1<<32 - 1}
	if err := NewWriter(&bytes.Buffer{}).WriteHeader(&e); err != nil {
		t.Error(err)
	}
}
