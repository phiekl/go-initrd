// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package unpack

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"pxy.se/go/initrd"
	"pxy.se/go/initrd/cpio"
	"pxy.se/go/initrd/kernelmodel"
)

// testStart is the time the tests started, of which later mtimes are of the
// time of unpacking (as of dirs of no dir entries at the end).
var testStart = time.Now().Add(-time.Second)

// memTemp is an initrd.Temp in memory.
type memTemp struct{ bytes.Buffer }

func (m *memTemp) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(m.Bytes()).ReadAt(p, off)
}

// unpackInitrd unpacks all archives of the initrd data into a tree as
// Linux does, as root, skipping entries of missing parents.
func unpackInitrd(t *testing.T, data []byte) *Tree {
	t.Helper()
	i, err := initrd.Read(context.Background(), bytes.NewReader(data), int64(len(data)), func() (initrd.Temp, error) { return &memTemp{}, nil })
	if err != nil {
		t.Fatalf("reading: %v", err)
	}
	tree := NewTree()
	u := New(tree, Options{AsRoot: true})
	for _, a := range i.Archives() {
		if err := u.Unpack(context.Background(), a, nil); err != nil {
			t.Fatalf("unpacking: %v", err)
		}
	}
	if err := u.Finish(); err != nil {
		t.Fatalf("finishing: %v", err)
	}
	return tree
}

// modelDump returns the tree as lines as kernelmodel's Rootfs.Dump with
// owners, sorted, of the root without its mtime, which Linux's rootfs
// keeps of its own without an entry of it.
func modelDump(t *testing.T, tree *Tree) []string {
	t.Helper()
	line := func(name string, n *Node) string {
		fields := []string{"/" + name, map[fs.FileMode]string{0: "reg", fs.ModeDir: "dir", fs.ModeSymlink: "lnk", fs.ModeNamedPipe: "fifo", fs.ModeSocket: "sock", fs.ModeDevice: "blk", fs.ModeDevice | fs.ModeCharDevice: "chr"}[n.Mode.Type()], fmt.Sprintf("%04o", UnixMode(n.Mode)), fmt.Sprintf("%d:%d", n.UID, n.GID)}
		if n.Mode&fs.ModeDevice != 0 {
			major, minor := DevNumbers(n.Rdev)
			fields = append(fields, fmt.Sprintf("rdev=%d:%d", major, minor))
		}
		return strings.Join(fields, " ")
	}
	lines := []string{line("", tree.Root())}
	first := map[*Node]string{}
	if err := tree.Walk(func(name string, n *Node) error {
		l := line(name, n)
		switch n.Mode.Type() {
		case 0:
			var data []byte
			if n.Data != nil {
				var err error
				if data, err = io.ReadAll(n.Data.Reader()); err != nil {
					return err
				}
			}
			sum := sha256.Sum256(data)
			l += fmt.Sprintf(" size=%d sha256=%x", len(data), sum[:8])
			if f, ok := first[n]; ok {
				l += " hardlink=/" + f
			} else {
				first[n] = name
			}
		case fs.ModeSymlink:
			l += " -> " + n.Target
		}
		if n.Mode.Type() != fs.ModeSymlink {
			mtime := n.Mtime.Unix()
			if !n.Mtime.Before(testStart) {
				// Of the time of unpacking, as Dump gives it.
				mtime = 0
			}
			l += fmt.Sprintf(" mtime=%d", mtime)
		}
		lines = append(lines, l)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	return lines
}

// checkModel checks that unpacking the initrd data gives the rootfs Linux
// would unpack, according to kernelmodel, unless Linux fails, as of
// entries of missing parents, which the model doesn't follow further.
func checkModel(t *testing.T, data []byte) {
	t.Helper()
	r, err := kernelmodel.Unpack(data, false)
	if err != nil {
		return
	}
	// Without the mtime of the root, and the symlinks of empty targets,
	// which Tree doesn't hold (as a directory can't).
	want := r.Dump(true)
	want[0] = strings.Join(strings.Fields(want[0])[:4], " ")
	want = slices.DeleteFunc(want, func(l string) bool { return strings.Contains(l, " lnk ") && strings.HasSuffix(l, " -> ") })
	if got := modelDump(t, unpackInitrd(t, data)); !slices.Equal(got, want) {
		t.Fatalf("unpacked:\n%s\nLinux unpacks:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// newcEntries returns newc entries of the given ones, without a trailer,
// with names as given (with a NUL added, unless they have one).
func newcEntries(list ...fullEntry) []byte {
	var b bytes.Buffer
	for _, x := range list {
		e := x.e
		if e.Nlink == 0 {
			e.Nlink = 1
		}
		name := e.Name
		if !strings.Contains(name, "\x00") {
			name += "\x00"
		}
		fmt.Fprintf(&b, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			e.Inode, e.Mode, e.UID, e.GID, e.Nlink, e.Mtime, len(x.data), 0, 0, e.RdevMajor, e.RdevMinor, len(name), 0)
		b.WriteString(name)
		b.Write(make([]byte, (4-b.Len()%4)%4))
		b.WriteString(x.data)
		b.Write(make([]byte, (4-b.Len()%4)%4))
	}
	return b.Bytes()
}

func gzipped(t testing.TB, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestModel checks unpacking against kernelmodel: of owners, devices and
// setuid bits, of entries replacing others, of hard links, of a symlink
// in a parent, and of an empty symlink, through which an entry is put.
func TestModel(t *testing.T) {
	trailer := fullEntry{cpio.Entry{Name: cpio.Trailer}, ""}
	for _, data := range [][]byte{
		newcEntries(
			fullEntry{cpio.Entry{Name: ".", Mode: 0o40700, UID: 3, GID: 4, Mtime: 5}, ""},
			fullEntry{cpio.Entry{Name: "dev", Mode: 0o40755, Mtime: 6}, ""},
			fullEntry{cpio.Entry{Name: "dev/console", Mode: 0o20600, RdevMajor: 5, RdevMinor: 1, Mtime: 7}, ""},
			// Beyond Linux's range, of which the numbers wrap.
			fullEntry{cpio.Entry{Name: "dev/big", Mode: 0o60660, RdevMajor: 4095 + 1, RdevMinor: 1 << 20, Mtime: 8}, ""},
			fullEntry{cpio.Entry{Name: "su", Mode: 0o106755, UID: 1000, GID: 1000, Mtime: 9}, "x"},
			fullEntry{cpio.Entry{Name: "tmp", Mode: 0o41777, UID: 1 << 30, GID: 1 << 31, Mtime: 10}, ""},
			fullEntry{cpio.Entry{Name: "ln", Mode: 0o120777, UID: 5, GID: 6}, "su"},
			fullEntry{cpio.Entry{Name: "sock", Mode: 0o140700, UID: 8}, ""},
			trailer,
		),
		newcEntries(
			fullEntry{cpio.Entry{Name: "d", Mode: 0o40500, Mtime: 1}, ""},
			fullEntry{cpio.Entry{Name: "d/x", Mode: 0o100644}, "x"},
			fullEntry{cpio.Entry{Name: "a", Mode: 0o100644, Inode: 5, Nlink: 2}, ""},
			fullEntry{cpio.Entry{Name: "b", Mode: 0o100444, Inode: 5, Nlink: 2}, "shared"},
			fullEntry{cpio.Entry{Name: "s", Mode: 0o120777}, "/d"},
			fullEntry{cpio.Entry{Name: "s/y", Mode: 0o100600}, "y"},
			fullEntry{cpio.Entry{Name: "d", Mode: 0o100644}, "new"},
			fullEntry{cpio.Entry{Name: "e", Mode: 0o120777}, ""},
			fullEntry{cpio.Entry{Name: "e/z", Mode: 0o10600, Mtime: 3}, ""},
			trailer,
		),
		// An early archive, and a compressed one replacing its file.
		append(newcEntries(fullEntry{cpio.Entry{Name: "f", Mode: 0o100644, Mtime: 1}, "early"}, trailer),
			gzipped(t, newcEntries(fullEntry{cpio.Entry{Name: "f", Mode: 0o100600, Mtime: 2}, "main"}, trailer))...),
	} {
		if _, err := kernelmodel.Unpack(data, false); err != nil {
			t.Fatalf("the model fails: %v", err)
		}
		checkModel(t, data)
	}
}

// modelArchives returns archives as described by ops, as Linux accepts
// them: of repeated entries, of other types than before, of hard links of
// which a later one has the data, of symlinks (maybe of empty targets), of
// dirs and FIFOs with data (which Linux skips), of names with NULs, or of
// the trailer, of any owners and modes, in one or more archives, with
// trailers (maybe of data) or not, compressed or not, and followed by zero
// padding or not. Each entry follows entries of its parents, as the model
// doesn't follow Linux past an entry of a missing one.
func modelArchives(t *testing.T, ops []byte) []byte {
	next := func() byte {
		if len(ops) == 0 {
			return 0
		}
		b := ops[0]
		ops = ops[1:]
		return b
	}
	// A path of 1-3 components of "a", "b" and "c", maybe with a leading
	// "./" or "/", or "." for the root, or the name of the trailer (which
	// only some types of entries are).
	name := func() string {
		b := next()
		switch b {
		case 0xff:
			return "."
		case 0xfe:
			return cpio.Trailer
		}
		p := ""
		for i := range int(b%3) + 1 {
			p = path.Join(p, string(rune('a'+int(b>>(2+2*i))%3)))
		}
		switch next() % 4 {
		case 1:
			p = "./" + p
		case 2:
			p = "/" + p
		case 3:
			// Which Linux takes up to the first NUL.
			p += "\x00junk\x00"
		}
		return p
	}
	var data []byte
	var entries []fullEntry
	// The paths given entries, with whether as dirs, to add entries of the
	// parents of paths that have none (or of other types, which these
	// replace).
	isDir := map[string]bool{}
	// An archive of the entries, with a trailer (maybe of data) or not,
	// compressed or not, and followed by zero padding or not.
	flush := func(b byte) {
		if b&1 == 0 {
			entries = append(entries, fullEntry{cpio.Entry{Name: cpio.Trailer}, strings.Repeat("j", int(b>>1&1)*4)})
		}
		if len(entries) == 0 {
			return
		}
		arc := newcEntries(entries...)
		if b&4 != 0 {
			data = append(data, gzipped(t, arc)...)
		} else {
			// At a 4-byte aligned offset, as Linux requires.
			data = append(data, make([]byte, (4-len(data)%4)%4)...)
			data = append(data, arc...)
		}
		if b&8 != 0 {
			data = append(data, make([]byte, 4)...)
		}
		entries = nil
	}
	for len(ops) > 0 {
		kind := next() % 8
		if kind == 7 {
			flush(next())
			continue
		}
		e := cpio.Entry{Name: name(), Mtime: int64(next()), Inode: uint32(len(entries) + 100)}
		e.UID, e.GID = uint32(next()%3), uint32(next()%3)
		perm := uint32(next())<<1 | uint32(next()&1)
		e.Mode = perm & 0o7777
		body := ""
		switch kind {
		case 0:
			e.Mode |= 0o100000
			body = strings.Repeat("x", int(next()%3))
		case 1:
			e.Mode |= 0o040000
			// Which Linux skips, as it has data.
			body = strings.Repeat("z", int(next()/0xf0))
		case 2:
			e.Mode = 0o120777
			// Or empty, which Linux creates, unlike symlink(2).
			if body = name(); next()%8 == 0 {
				body = ""
			}
		case 3:
			// A hard link of one of a few inodes.
			e.Mode |= 0o100000
			e.Inode, e.Nlink = uint32(next()%3+1), 2
			body = strings.Repeat("y", int(next()%3))
		case 4:
			e.Mode |= 0o010000
			body = strings.Repeat("z", int(next()/0xf0))
		case 5:
			e.Mode |= 0o140000
			body = strings.Repeat("z", int(next()/0xf0))
		case 6:
			// A device, of numbers beyond Linux's range too.
			e.Mode |= []uint32{0o020000, 0o060000}[next()&1]
			e.RdevMajor, e.RdevMinor = uint32(next())<<4, uint32(next())<<13
		}
		name, _, _ := strings.Cut(e.Name, "\x00")
		p := strings.TrimLeft(path.Clean(name), "/")
		var parents []string
		for q := path.Dir(p); q != "."; q = path.Dir(q) {
			if !isDir[q] {
				parents = append(parents, q)
			}
		}
		for _, q := range slices.Backward(parents) {
			entries = append(entries, fullEntry{cpio.Entry{Name: q, Mode: 0o40755}, ""})
			isDir[q] = true
		}
		isDir[p] = kind == 1
		entries = append(entries, fullEntry{e, body})
	}
	flush(0)
	return data
}

// FuzzModel checks that unpacking archives gives the rootfs Linux would
// unpack, according to kernelmodel.
func FuzzModel(f *testing.F) {
	// GNU cpio's hard links, of a read-only file, then an archive replacing
	// its data.
	f.Add([]byte{3, 0, 1, 0, 0, 0x92, 0, 0, 0, 0, 3, 4, 1, 0, 0, 0x92, 0, 0, 0, 2, 7, 0, 0, 1, 0x80, 0, 0, 0, 0, 1})
	// A dir repeated after its subdir, of mode 0000, and a symlink to it.
	f.Add([]byte{1, 0, 0, 1, 0, 0, 0xff, 1, 0, 1, 4, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 2, 8, 0, 0, 0, 0, 0, 0, 0, 0})
	// A device of numbers that wrap, owned by another user.
	f.Add([]byte{6, 5, 0, 7, 2, 1, 0x91, 1, 1, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 400 {
			return
		}
		checkModel(t, modelArchives(t, ops))
	})
}
