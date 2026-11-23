// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package unpack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"pxy.se/go/initrd/cpio"
)

type fullEntry struct {
	e    cpio.Entry
	data string
}

// archive returns the cpio archive of the given entries, as they are but for
// their sizes, and links (of 1 if 0).
func archive(t testing.TB, list ...fullEntry) *cpio.Archive {
	t.Helper()
	b := archiveBytes(t, list...)
	a, err := cpio.Read(bytes.NewReader(b), int64(len(b)), 0)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// warnings collects the warnings of an unpacker, as their messages and
// the names of their entries.
type warnings []string

func (w *warnings) warn(msg string, args ...any) {
	for i := 0; i+1 < len(args); i += 2 {
		if name, ok := args[i+1].(Name); ok {
			msg += ": " + string(name)
		}
	}
	*w = append(*w, msg)
}

// unpackTree unpacks the archives in a new tree with the options, of which
// Warn collects the warnings, and returns the tree dumped (see dump).
func unpackTree(t *testing.T, opts Options, archives ...*cpio.Archive) ([]string, warnings) {
	t.Helper()
	var w warnings
	opts.Warn = w.warn
	tree := NewTree()
	u := New(tree, opts)
	for _, a := range archives {
		if err := u.Unpack(context.Background(), a, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := u.Finish(); err != nil {
		t.Fatal(err)
	}
	return dump(t, tree), w
}

// dump returns the nodes of the tree as lines of their names, types, modes,
// owners, mtimes of all but dirs, data or targets, and hard links.
func dump(t *testing.T, tree *Tree) []string {
	t.Helper()
	var lines []string
	first := map[*Node]string{}
	if err := tree.Walk(func(name string, n *Node) error {
		l := fmt.Sprintf("%s %s %04o %d:%d", name, FileTypeName(n.Mode), UnixMode(n.Mode), n.UID, n.GID)
		if !n.Mode.IsDir() {
			l += fmt.Sprintf(" %d", n.Mtime.Unix())
		}
		switch {
		case n.Mode.Type() == fs.ModeSymlink:
			l += " -> " + n.Target
		case n.Mode.IsRegular():
			if f, ok := first[n]; ok {
				l += " = " + f
				break
			}
			first[n] = name
			if n.Data != nil {
				data, err := io.ReadAll(n.Data.Reader())
				if err != nil {
					return err
				}
				l += " " + string(data)
			}
		}
		lines = append(lines, l)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return lines
}

func TestUnpack(t *testing.T) {
	got, w := unpackTree(t, Options{AsRoot: true}, archive(t,
		fullEntry{cpio.Entry{Name: ".", Mode: 0o40755}, ""},
		fullEntry{cpio.Entry{Name: "d", Mode: 0o40750, UID: 1, GID: 2, Mtime: 5}, ""},
		fullEntry{cpio.Entry{Name: "d/f", Mode: 0o100640, Mtime: 6}, "data"},
		fullEntry{cpio.Entry{Name: "d/h", Mode: 0o100640, Mtime: 6, Inode: 7, Nlink: 2}, ""},
		fullEntry{cpio.Entry{Name: "d/i", Mode: 0o100640, Mtime: 6, Inode: 7, Nlink: 2}, "linked"},
		fullEntry{cpio.Entry{Name: "s", Mode: 0o120777, Mtime: 7}, "d"},
		// Through the symlink.
		fullEntry{cpio.Entry{Name: "s/g", Mode: 0o104755, Mtime: 8}, "g"},
		fullEntry{cpio.Entry{Name: "c", Mode: 0o20600, RdevMajor: 5, RdevMinor: 1, Mtime: 9}, ""},
		fullEntry{cpio.Entry{Name: cpio.Trailer}, ""},
	))
	want := []string{
		"c char 0600 0:0 9",
		"d dir 0750 1:2",
		"d/f file 0640 0:0 6 data",
		"d/g file 4755 0:0 8 g",
		"d/h file 0640 0:0 6 linked",
		"d/i file 0640 0:0 6 = d/h",
		"s symlink 0777 0:0 7 -> d",
	}
	if !slices.Equal(got, want) || len(w) > 0 {
		t.Errorf("got\n%s\nwarnings %q", strings.Join(got, "\n"), w)
	}
}

// TestUnpackMissingParents checks that entries of missing parents are
// skipped, as Linux skips them, but of their hard links, which later links
// fail of, and that with CreateParents, they're created and listed.
func TestUnpackMissingParents(t *testing.T) {
	a := archive(t,
		fullEntry{cpio.Entry{Name: "a/f", Mode: 0o100644, Inode: 3, Nlink: 2}, "f"},
		fullEntry{cpio.Entry{Name: "g", Mode: 0o100644, Inode: 3, Nlink: 2}, ""},
		fullEntry{cpio.Entry{Name: "b/c/d", Mode: 0o40755}, ""},
		fullEntry{cpio.Entry{Name: "b", Mode: 0o40700}, ""},
		fullEntry{cpio.Entry{Name: "b/e", Mode: 0o100600}, "e"},
	)
	got, w := unpackTree(t, Options{AsRoot: true}, a)
	want := []string{"b dir 0700 0:0", "b/e file 0600 0:0 0 e"}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if !slices.Equal(w, []string{
		"skipping entry of which a parent dir is missing, as Linux does: a/f",
		"skipping hard link that can't be created, as Linux does: g",
		"skipping entry of which a parent dir is missing, as Linux does: b/c/d",
	}) {
		t.Errorf("got warnings %q", w)
	}

	tree := NewTree()
	u := New(tree, Options{AsRoot: true, CreateParents: true})
	if err := u.Unpack(context.Background(), a, nil); err != nil {
		t.Fatal(err)
	}
	if err := u.Finish(); err != nil {
		t.Fatal(err)
	}
	if got := u.Parents(); !slices.Equal(got, []string{"a", "b/c"}) {
		t.Errorf("got parents %q", got)
	}
	if got := dump(t, tree); !slices.Contains(got, "g file 0644 0:0 0 = a/f") || !slices.Contains(got, "b/c/d dir 0755 0:0") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

// TestUnpackLinksUntilTrailer checks that hard links are of the archives
// before without a trailer too, as Linux only resets them at trailers.
func TestUnpackLinksUntilTrailer(t *testing.T) {
	first := archive(t, fullEntry{cpio.Entry{Name: "f", Mode: 0o100644, Inode: 3, Nlink: 2}, "f"})
	// Without the trailer, as of an archive cut there.
	first.Trailer = false
	second := archive(t, fullEntry{cpio.Entry{Name: "g", Mode: 0o100644, Inode: 3, Nlink: 2}, ""})
	got, _ := unpackTree(t, Options{AsRoot: true}, first, second)
	if !slices.Contains(got, "g file 0644 0:0 0 = f") {
		t.Errorf("without a trailer, got\n%s", strings.Join(got, "\n"))
	}
	first.Trailer = true
	got, _ = unpackTree(t, Options{AsRoot: true}, first, second)
	if slices.Contains(got, "g file 0644 0:0 0 = f") {
		t.Errorf("with a trailer, got\n%s", strings.Join(got, "\n"))
	}
}

// TestUnpackSelected checks that the data of an excluded hard link is of
// the selected links, which Linux writes it to.
func TestUnpackSelected(t *testing.T) {
	a := archive(t,
		fullEntry{cpio.Entry{Name: "f", Mode: 0o100644, Inode: 3, Nlink: 2}, ""},
		fullEntry{cpio.Entry{Name: "g", Mode: 0o100644, Inode: 3, Nlink: 2}, "data"},
	)
	tree := NewTree()
	u := New(tree, Options{AsRoot: true})
	if err := u.Unpack(context.Background(), a, func(e *cpio.Entry) bool { return e.Name == "f" }); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, tree); !slices.Equal(got, []string{"f file 0644 0:0 0 data"}) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

// failingFS fails setting owners, as without privileges.
type failingFS struct {
	*Tree
}

func (failingFS) Chown(name string, uid, gid int) error {
	return &fs.PathError{Op: "chown", Path: name, Err: syscall.EPERM}
}

func TestUnpackUnextractable(t *testing.T) {
	a := archive(t, fullEntry{cpio.Entry{Name: "f", Mode: 0o100644, UID: 5}, ""})
	err := New(failingFS{NewTree()}, Options{AsRoot: true}).Unpack(context.Background(), a, nil)
	if e, ok := errors.AsType[*UnextractableError](err); !ok || e.Name != "f" || e.What != "the owner 5:0" || !errors.Is(err, syscall.EPERM) {
		t.Errorf("got %v", err)
	}
	// Continuing, or stopping with the error given.
	var got []string
	stop := errors.New("stop")
	for _, result := range []error{nil, stop} {
		err := New(failingFS{NewTree()}, Options{AsRoot: true, Unextractable: func(e *cpio.Entry, what string, err error) error {
			got = append(got, e.Name+": "+what)
			return result
		}}).Unpack(context.Background(), a, nil)
		if err != result {
			t.Errorf("got %v, want %v", err, result)
		}
	}
	if !slices.Equal(got, []string{"f: the owner 5:0", "f: the owner 5:0"}) {
		t.Errorf("got %q", got)
	}
}

func TestUnpackEntryError(t *testing.T) {
	a := archive(t, fullEntry{cpio.Entry{Name: "f", Mode: 0o100644}, "x"})
	// Of the crc format, of a wrong checksum.
	a.Entries[0].HasCheck, a.Entries[0].Check = true, 1
	err := New(NewTree(), Options{AsRoot: true}).Unpack(context.Background(), a, nil)
	if e, ok := errors.AsType[*EntryError](err); !ok || e.Name != "f" || e.Excluded || !errors.Is(err, cpio.ErrChecksum) {
		t.Errorf("got %v", err)
	}
}

func TestUnpackCancelled(t *testing.T) {
	stop := errors.New("stopped")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(stop)
	a := archive(t, fullEntry{cpio.Entry{Name: "f", Mode: 0o100644}, ""})
	if err := New(NewTree(), Options{}).Unpack(ctx, a, nil); !errors.Is(err, stop) {
		t.Errorf("got %v", err)
	}
}

func TestResolve(t *testing.T) {
	tree := NewTree()
	for _, err := range []error{
		tree.Mkdir("a", 0o755), tree.Mkdir("a/b", 0o755), tree.Mkdir("a/b/c", 0o755),
		tree.WriteFile("f", Data{}, 0o644),
		tree.Symlink("a/b", "x"), tree.Symlink("x/../b", "y"), tree.Symlink("/a", "abs"), tree.Symlink("loop", "loop"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	u := New(tree, Options{})
	for name, want := range map[string]string{
		".": ".", "/": ".", "../..": ".", "a/b": "a/b",
		// The last component isn't followed.
		"x": "x", "x/c": "a/b/c", "y/c": "a/b/c", "x/..": "a",
		// Absolute targets are from the root.
		"abs/b": "a/b",
		// Parents that don't exist are left to create.
		"missing/z": "missing/z",
	} {
		if got, err := u.resolve(name); err != nil || got != want {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"loop/c", "f/c", "missing/../z"} {
		if _, err := u.resolve(name); !errors.Is(err, errLookup) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestFinishVanishedDeferredDir(t *testing.T) {
	// Not failing, should a deferred dir not exist at the end.
	var w warnings
	u := New(NewTree(), Options{Warn: w.warn})
	u.dirModes = append(u.dirModes, dirMode{"gone", cpio.Entry{Name: "gone", Mode: 0o40500}})
	if err := u.Finish(); err != nil || len(w) != 1 || !strings.Contains(w[0], "no longer exists") {
		t.Errorf("got %v, %q", err, w)
	}
}

func TestTreeErrors(t *testing.T) {
	m := NewTree()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(m.Mkdir("d", 0o755))
	must(m.WriteFile("d/f", Data{}, 0o644))
	must(m.Symlink("d", "s"))
	must(m.Symlink("/d/f", "abs"))
	must(m.Symlink("loop", "loop"))
	must(m.Mknod("p", 0o10644, 0))
	for _, c := range []struct {
		desc string
		err  error
		want error
	}{
		{"mkdir of an existing name", m.Mkdir("d", 0o755), fs.ErrExist},
		{"mkdir through a file", m.Mkdir("d/f/x", 0o755), syscall.ENOTDIR},
		{"mkdir in a missing dir", m.Mkdir("x/y", 0o755), fs.ErrNotExist},
		{"remove of a non-empty dir", m.Remove("d"), syscall.ENOTEMPTY},
		{"remove of a missing name", m.Remove("x"), fs.ErrNotExist},
		{"link to a dir", m.Link("d", "l"), syscall.EPERM},
		{"link to an existing name", m.Link("d/f", "s"), fs.ErrExist},
		{"symlink of an existing name", m.Symlink("x", "d"), fs.ErrExist},
		{"mknod of an existing name", m.Mknod("d", 0o10644, 0), fs.ErrExist},
		{"writing a dir", m.WriteFile("d", Data{}, 0o644), syscall.EISDIR},
		{"writing through a symlink to a dir", m.WriteFile("s", Data{}, 0o644), syscall.EISDIR},
		{"lchtimes through a file", m.Lchtimes("d/f/x", time.Time{}), syscall.ENOTDIR},
		{"stat of a symlink loop", func() error { _, err := m.Stat("loop"); return err }(), syscall.ELOOP},
		{"readlink of a dir", func() error { _, err := m.Readlink("d"); return err }(), syscall.EINVAL},
	} {
		if !errors.Is(c.err, c.want) {
			t.Errorf("%s: got %v, want %v", c.desc, c.err, c.want)
		}
	}
	if err := m.WriteFile("p", Data{}, 0o644); err == nil {
		t.Error("writing a FIFO: got no error")
	}
	// Symlinks are followed, of absolute targets from the root, but by
	// Lstat.
	if fi, err := m.Stat("abs"); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("stat of an absolute symlink: got %v, %v", fi, err)
	}
	if fi, err := m.Lstat("s"); err != nil || fi.Mode().Type() != fs.ModeSymlink {
		t.Errorf("lstat of a symlink: got %v, %v", fi, err)
	}
	if fi, err := m.Lstat("s/f"); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("lstat through a symlink: got %v, %v", fi, err)
	}
	// Hard links share their inode, also of its attributes.
	must(m.Link("d/f", "h"))
	must(m.Chown("h", 1, 2))
	if fi, err := m.Lstat("d/f"); err != nil || fi.Sys().(*Node).UID != 1 {
		t.Errorf("hard link: got %v, %v", fi, err)
	}
	// Removing a hard link keeps the other.
	must(m.Remove("h"))
	if _, err := m.Lstat("d/f"); err != nil {
		t.Errorf("hard link removed: %v", err)
	}
	// Writing through a dangling symlink creates its target.
	must(m.Symlink("d/new", "dangling"))
	must(m.WriteFile("dangling", Data{}, 0o600))
	if fi, err := m.Lstat("d/new"); err != nil || fi.Mode() != 0o600 {
		t.Errorf("writing through a dangling symlink: got %v, %v", fi, err)
	}
	// The root can't be removed, or made again.
	if err := m.Remove("."); err == nil {
		t.Error("removing the root: got no error")
	}
	if err := m.Mkdir(".", 0o755); !errors.Is(err, fs.ErrExist) {
		t.Errorf("mkdir of the root: got %v", err)
	}
}
