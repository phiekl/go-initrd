// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package unpack

import (
	"bytes"
	"context"
	"testing"

	"pxy.se/go/initrd/cpio"
)

// FuzzUnpack checks that unpacking any archive in memory, as Linux does and
// creating parents, and walking the tree, ends without a panic.
func FuzzUnpack(f *testing.F) {
	f.Add(archiveBytes(f,
		fullEntry{cpio.Entry{Name: "a", Mode: 0o40500}, ""},
		fullEntry{cpio.Entry{Name: "a/b", Mode: 0o40000}, ""},
		fullEntry{cpio.Entry{Name: "x", Mode: 0o120777}, "a/b"},
		fullEntry{cpio.Entry{Name: "x/c", Mode: 0o40000}, ""},
		fullEntry{cpio.Entry{Name: "m/f", Mode: 0o100444, Nlink: 2, Inode: 9}, ""},
		fullEntry{cpio.Entry{Name: "g", Mode: 0o100444, Nlink: 2, Inode: 9}, "linked"},
		fullEntry{cpio.Entry{Name: "a", Mode: 0o40000}, ""},
		fullEntry{cpio.Entry{Name: "e", Mode: 0o120777}, ""},
		fullEntry{cpio.Entry{Name: "e/p", Mode: 0o10644}, ""},
	))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := cpio.Read(bytes.NewReader(data), int64(len(data)), 0)
		if err != nil {
			return
		}
		for _, parents := range []bool{false, true} {
			tree := NewTree()
			u := New(tree, Options{AsRoot: true, CreateParents: parents})
			if u.Unpack(context.Background(), a, nil) != nil || u.Finish() != nil {
				continue
			}
			_ = tree.Walk(func(string, *Node) error { return nil })
		}
	})
}

// archiveBytes returns the cpio archive of the given entries, as they are
// but for their sizes, and links (of 1 if 0).
func archiveBytes(t testing.TB, list ...fullEntry) []byte {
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
