// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package kernelmodel

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"pxy.se/go/initrd/internal/testtools"
)

type entry struct {
	name  string
	mode  uint32
	data  string
	ino   uint32
	nlink uint32
}

// archive returns a newc archive of the entries, padded to 4 bytes only.
func archive(entries ...entry) []byte {
	return entries_(append(entries, entry{name: "TRAILER!!!"})...)
}

// entries_ returns newc entries, padded to 4 bytes only, without a trailer.
// Their names get a NUL, unless they have one (to end them otherwise).
func entries_(entries ...entry) []byte {
	var b bytes.Buffer
	for _, e := range entries {
		if e.nlink == 0 {
			e.nlink = 1
		}
		name := e.name
		if !strings.Contains(name, "\x00") {
			name += "\x00"
		}
		fmt.Fprintf(&b, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			e.ino, e.mode, 0, 0, e.nlink, 1700000000, len(e.data), 0, 0, 0, 0, len(name), 0)
		b.WriteString(name)
		b.Write(make([]byte, (4-b.Len()%4)%4))
		b.WriteString(e.data)
		b.Write(make([]byte, (4-b.Len()%4)%4))
	}
	return b.Bytes()
}

// unterminated returns the newc entry, of which the name size is taken
// without the terminating NUL, which its name must be padded with.
func unterminated(e entry) []byte {
	b := entries_(e)
	copy(b[94:102], fmt.Sprintf("%08X", len(e.name)))
	return b
}

func gzipped(data []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(data)
	w.Close()
	return b.Bytes()
}

func dump(t *testing.T, data []byte, early bool) []string {
	t.Helper()
	r, err := Unpack(data, early)
	if err != nil {
		t.Fatal(err)
	}
	return r.Dump(true)
}

func TestUnpack(t *testing.T) {
	early := archive(entry{name: "kernel", mode: 0o40755})
	main := gzipped(archive(
		entry{name: ".", mode: 0o40700},
		entry{name: "a", mode: 0o100644, ino: 5, nlink: 2},
		entry{name: "b", mode: 0o100644, data: "shared", ino: 5, nlink: 2},
		entry{name: "l", mode: 0o120777, data: "a"},
	))
	got := dump(t, append(early, main...), false)
	want := []string{
		"/ dir 0700 0:0 mtime=1700000000",
		"/a reg 0644 0:0 size=6 sha256=a4d26868017c0ccf mtime=1700000000",
		"/b reg 0644 0:0 size=6 sha256=a4d26868017c0ccf hardlink=/a mtime=1700000000",
		"/kernel dir 0755 0:0 mtime=1700000000",
		"/l lnk 0777 0:0 -> a",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The early view only has the leading uncompressed archives.
	if got := dump(t, append(early, main...), true); len(got) != 2 || got[1] != "/kernel dir 0755 0:0 mtime=1700000000" {
		t.Errorf("early: got %q", got)
	}
}

// TestUnpackExisting checks entries of paths that exist: of non-empty dirs,
// which can't be replaced, and of files whose inode is kept.
func TestUnpackExisting(t *testing.T) {
	got := dump(t, archive(
		entry{name: "d", mode: 0o40755},
		entry{name: "d/x", mode: 0o100644, data: "x"},
		entry{name: "a", mode: 0o100644, ino: 5, nlink: 2},
		entry{name: "b", mode: 0o100644, data: "shared", ino: 5, nlink: 2},
		// The file is opened, so its hard link changes too.
		entry{name: "a", mode: 0o100600, data: "z"},
		// Neither a file, nor a symlink, nor a hard link replaces the dir.
		entry{name: "d", mode: 0o100644, data: "new"},
		entry{name: "d", mode: 0o120777, data: "a"},
		entry{name: "h", mode: 0o100644, ino: 9, nlink: 2},
		entry{name: "d", mode: 0o100644, ino: 9, nlink: 2},
		// But a FIFO's mode is set of it.
		entry{name: "d", mode: 0o10600},
		// A dir with data is skipped.
		entry{name: "e", mode: 0o40755, data: "q"},
		// The root can't be replaced.
		entry{name: ".", mode: 0o100644},
	), false)
	want := []string{
		"/ dir 0755 0:0 mtime=0",
		"/a reg 0600 0:0 size=1 sha256=594e519ae499312b mtime=1700000000",
		"/b reg 0600 0:0 size=1 sha256=594e519ae499312b hardlink=/a mtime=1700000000",
		"/d dir 0600 0:0 mtime=1700000000",
		"/d/x reg 0644 0:0 size=1 sha256=2d711642b726b044 mtime=1700000000",
		"/h reg 0644 0:0 size=0 sha256=e3b0c44298fc1c14 mtime=1700000000",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestUnpackDirMtimes checks that the mtimes of dirs are set at the end, of
// the first entry of each, of whatever is at its path.
func TestUnpackDirMtimes(t *testing.T) {
	arc := archive(
		entry{name: "d", mode: 0o40755},
		entry{name: "d", mode: 0o40755},
		entry{name: "f", mode: 0o40755},
		entry{name: "f", mode: 0o100644, data: "x"},
	)
	// The entries have mtimes 1 to 4, of which the file gets that of the
	// dir it replaced.
	for i, mtime := range []string{"00000001", "00000002", "00000003", "00000004"} {
		pos := bytes.Index(arc, []byte("070701"))
		for range i {
			pos += 6 + bytes.Index(arc[pos+6:], []byte("070701"))
		}
		copy(arc[pos+6+5*8:], mtime)
	}
	got := dump(t, arc, false)
	want := []string{
		"/ dir 0755 0:0 mtime=0",
		"/d dir 0755 0:0 mtime=1",
		"/f reg 0644 0:0 size=1 sha256=2d711642b726b044 mtime=3",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestUnpackStream checks that, as Linux unpacks a stream of entries, the
// trailer is optional (but resets the hard links), entries may be followed
// by zero padding, and a trailer's data is skipped.
func TestUnpackStream(t *testing.T) {
	for desc, c := range map[string]struct {
		data []byte
		want []string
	}{
		"no trailer": {entries_(entry{name: "a", mode: 0o100644, data: "x"}), []string{"/a"}},
		"no trailer, then gzip": {
			append(entries_(entry{name: "a", mode: 0o100644, data: "x"}), gzipped(archive(entry{name: "b", mode: 0o100644}))...),
			[]string{"/a", "/b"},
		},
		"zeros between entries": {
			append(append(entries_(entry{name: "a", mode: 0o100644}), make([]byte, 8)...), archive(entry{name: "b", mode: 0o100644})...),
			[]string{"/a", "/b"},
		},
		"trailer with data": {
			append(entries_(entry{name: "a", mode: 0o100644}, entry{name: "TRAILER!!!", data: "junk"}), archive(entry{name: "b", mode: 0o100644})...),
			[]string{"/a", "/b"},
		},
		// Only do_name() checks for the trailer, while symlinks go to
		// do_symlink().
		"symlink named as the trailer": {
			append(entries_(entry{name: "TRAILER!!!", mode: 0o120777, data: "x"}), archive(entry{name: "b", mode: 0o100644})...),
			[]string{"/TRAILER!!!", "/b"},
		},
		// Of entries skipped by do_header(), names aren't read.
		"unterminated name of a skipped entry": {
			append(unterminated(entry{name: "abc", mode: 0o40755, data: "x"}), archive(entry{name: "b", mode: 0o100644})...),
			[]string{"/b"},
		},
		// Names and symlink targets are C strings.
		"name with a NUL": {archive(entry{name: "a\x00b\x00", mode: 0o100644}), []string{"/a"}},
		"empty name":      {archive(entry{name: "", mode: 0o40755}), nil},
		// Which only symlink(2) rejects.
		"empty target": {archive(entry{name: "l", mode: 0o120777}), []string{"/l"}},
		"long target":  {archive(entry{name: "l", mode: 0o120777, data: strings.Repeat("x", 4097)}), nil},
		// Read, but too long with its NUL for init_symlink().
		"target of PATH_MAX": {archive(entry{name: "l", mode: 0o120777, data: strings.Repeat("x", 4096)}), nil},
		"target of less":     {archive(entry{name: "l", mode: 0o120777, data: strings.Repeat("x", 4095)}), []string{"/l"}},
		"long name":          {archive(entry{name: strings.Repeat("x", 4096), mode: 0o40755}), nil},
	} {
		r, err := Unpack(c.data, false)
		if err != nil {
			t.Errorf("%s: %v", desc, err)
			continue
		}
		var got []string
		for _, l := range r.Dump(false)[1:] {
			got = append(got, strings.Fields(l)[0])
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q", desc, got)
		}
	}

	// Hard links reach across archives without trailers (into compressed
	// data too), but not across trailers.
	linked := func(between []byte) bool {
		data := append(entries_(entry{name: "a", mode: 0o100644, ino: 5, nlink: 2, data: "x"}), between...)
		data = append(data, gzipped(archive(entry{name: "b", mode: 0o100644, ino: 5, nlink: 2}))...)
		r, err := Unpack(data, false)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(strings.Join(r.Dump(false), "\n"), "hardlink=/a")
	}
	if !linked(nil) || linked(entries_(entry{name: "TRAILER!!!"})) {
		t.Error("hard links aren't reset by trailers only")
	}

	// After an entry, the state is Reset, of which an empty stream is fine.
	if _, err := Unpack(append(archive(entry{name: "a", mode: 0o100644}), gzipped(nil)...), false); err != nil {
		t.Errorf("empty stream: %v", err)
	}

}

// TestUnpackBuiltin checks that the initrd is unpacked after the built-in
// initramfs anew: of its own hard links (of the built-in initramfs without a
// trailer), and the mtimes of dir entries set at the end of the built-in
// initramfs, of dirs the initrd changes (as the time of the unpacking, 0).
func TestUnpackBuiltin(t *testing.T) {
	builtin := entries_(
		entry{name: "dev", mode: 0o40755},
		entry{name: "root", mode: 0o40700},
		entry{name: "a", mode: 0o100644, data: "x", ino: 3, nlink: 2},
	)
	data := archive(entry{name: "dev/x", mode: 0o100644}, entry{name: "b", mode: 0o100644, data: "y", ino: 3, nlink: 2})
	r, err := UnpackWith(data, Options{Builtin: builtin})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.Dump(false), "\n")
	for _, want := range []string{"\n/b reg 0644 size=1 sha256=a1fce4363854ff88 mtime=1700000000\n", "\n/dev dir 0755 mtime=0\n", "\n/root dir 0700 mtime=1700000000"} {
		if !strings.Contains(got, want) {
			t.Errorf("got\n%s\nwant %q", got, want)
		}
	}
}

// TestUnpackTmpfs checks that the root of tmpfs is of mode 1777, unless of a
// "." entry.
func TestUnpackTmpfs(t *testing.T) {
	for _, c := range []struct {
		data []byte
		want string
	}{
		{archive(entry{name: "f", mode: 0o100644}), "/ dir 1777 mtime=0"},
		{archive(entry{name: ".", mode: 0o40700}), "/ dir 0700 mtime=1700000000"},
	} {
		r, err := UnpackWith(c.data, Options{Tmpfs: true})
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Dump(false)[0]; got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

// TestUnpackLookup checks that names are looked up as Linux does: through
// symlinks of parents, of which absolute targets are from the root, and
// with ".." the parent (of the root, the root).
func TestUnpackLookup(t *testing.T) {
	dirs := []entry{{name: "usr", mode: 0o40755}, {name: "usr/lib", mode: 0o40755}, {name: "usr/bin", mode: 0o40755}}
	for desc, c := range map[string]struct {
		entries []entry
		want    string
	}{
		"relative symlink":          {[]entry{{name: "lib", mode: 0o120777, data: "usr/lib"}, {name: "lib/m", mode: 0o100644}}, "/usr/lib/m"},
		"absolute symlink":          {[]entry{{name: "bin", mode: 0o120777, data: "/usr/bin"}, {name: "bin/sh", mode: 0o100644}}, "/usr/bin/sh"},
		"dot-dot through a symlink": {[]entry{{name: "l", mode: 0o120777, data: "usr/lib"}, {name: "l/../f", mode: 0o100644}}, "/usr/f"},
		"dot-dot of the root":       {[]entry{{name: "../../f", mode: 0o100644}}, "/f"},
		"empty symlink":             {[]entry{{name: "usr/l", mode: 0o120777}, {name: "usr/l/f", mode: 0o100644}}, "/usr/f"},
	} {
		r, err := Unpack(archive(append(slices.Clone(dirs), c.entries...)...), false)
		if err != nil {
			t.Errorf("%s: %v", desc, err)
			continue
		}
		if got := strings.Join(r.Dump(false), "\n"); !strings.Contains(got, "\n"+c.want+" reg ") {
			t.Errorf("%s: got\n%s", desc, got)
		}
	}
	// A symlink loop fails the lookup.
	if _, err := Unpack(archive(entry{name: "l", mode: 0o120777, data: "l"}, entry{name: "l/f", mode: 0o100644}), false); err == nil {
		t.Error("lookup through a symlink loop didn't fail")
	}
}

func TestUnpackErrors(t *testing.T) {
	arc := archive(entry{name: "f", mode: 0o100644, data: "x"})
	for want, data := range map[string][]byte{
		"invalid magic at start of compressed archive": append([]byte{0, 0}, arc...),
		"broken padding":                    append(append(append([]byte{}, arc...), 0, 0), arc...),
		"junk within compressed archive":    gzipped(append(append([]byte{}, arc...), 'X')),
		"parent directory missing for: a/b": archive(entry{name: "a/b", mode: 0o100644}),
		"truncated cpio data":               arc[:len(arc)-130],
		"decompressor failed":               gzipped(arc)[:20],
		"malformed archive":                 append(unterminated(entry{name: "abc", mode: 0o100644}), archive()...),
		// Of an empty stream before any entry, the state is Start.
		"junk at the end of compressed archive": gzipped(nil),
		// After a skipped entry before any other, the state is Start, so
		// that zero padding is taken as a header.
		"no cpio magic": append(entries_(entry{name: "d", mode: 0o40755, data: "x"}), make([]byte, 8)...),
	} {
		var e *Error
		if _, err := Unpack(data, false); !errors.As(err, &e) || e.Msg != want {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

// TestStreamEnds checks that the end of each compression's stream is found,
// with the real compressors, so that what follows is unpacked too.
func TestStreamEnds(t *testing.T) {
	first := archive(entry{name: "first", mode: 0o100644, data: strings.Repeat("linux ", 10000)})
	next := archive(entry{name: "next", mode: 0o100644, data: "x"})
	for _, command := range []string{"gzip", "bzip2", "xz --check=crc32", "lzma", "zstd -q", "lzop -c", "lz4 -l -c"} {
		t.Run(strings.Fields(command)[0], func(t *testing.T) {
			testtools.Need(t, strings.Fields(command)[0])
			cmd := exec.Command("sh", "-c", command)
			cmd.Stdin = bytes.NewReader(first)
			stream, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			// Zero padding to 4 bytes, which lz4 data may also be followed by.
			data := append(stream, make([]byte, (4-len(stream)%4)%4)...)
			if !strings.HasPrefix(command, "lz4") {
				data = append(data, next...)
			}
			got := dump(t, data, false)
			if len(got) < 2 || !strings.HasPrefix(got[1], "/first reg 0644 0:0 size=60000 ") {
				t.Errorf("got %q", got)
			}
			if !strings.HasPrefix(command, "lz4") && (len(got) != 3 || !strings.HasPrefix(got[2], "/next ")) {
				t.Errorf("got %q", got)
			}
		})
	}
}

// TestXZEmbeddedFooter checks that the end of an xz stream isn't taken to be
// at the footer of an xz file in it, stored uncompressed (as kernel modules
// compressed with xz), as Linux decodes the stream to its end.
func TestXZEmbeddedFooter(t *testing.T) {
	testtools.Need(t, "xz")
	xzed := func(args string, data []byte) []byte {
		t.Helper()
		cmd := exec.Command("sh", "-c", "xz "+args)
		cmd.Stdin = bytes.NewReader(data)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	random := func(n int) []byte {
		b := make([]byte, n)
		rand.Read(b)
		return b
	}
	// Of other modules at each offset modulo 4 (so that a footer is 4-byte
	// aligned in the stream), followed by random data, so that their ends
	// are stored uncompressed.
	var entries []entry
	for i := range 4 {
		module := xzed("--check=crc32", random(100000))
		data := strings.Repeat("x", i) + string(module) + string(random(100000))
		entries = append(entries, entry{name: fmt.Sprintf("m%d.ko.xz", i), mode: 0o100644, data: data})
	}
	data := xzed("--check=crc32", archive(entries...))
	r, err := Unpack(data, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(r.Dump(false)); n != 5 {
		t.Errorf("got %d entries", n)
	}
}

// TestXZCheck checks that only xz's CRC32 or no check is accepted, as by
// Linux.
func TestXZCheck(t *testing.T) {
	testtools.Need(t, "xz")
	cmd := exec.Command("xz", "--check=crc64")
	cmd.Stdin = bytes.NewReader(archive(entry{name: "f", mode: 0o100644}))
	stream, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(stream, false); !errors.Is(err, errDecompressor) {
		t.Errorf("got %v", err)
	}
}

// TestLZ4End checks that lz4 data ends at zero padding, after which Linux goes
// on, but not at other data.
func TestLZ4End(t *testing.T) {
	testtools.Need(t, "lz4")
	cmd := exec.Command("lz4", "-l", "-c")
	cmd.Stdin = bytes.NewReader(archive(entry{name: "first", mode: 0o100644, data: "x"}))
	stream, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	next := archive(entry{name: "next", mode: 0o100644})

	// Concatenated streams, zero padding, and another part after it.
	data := append(append(append([]byte{}, stream...), stream...), make([]byte, 100+(4-len(stream)*2%4)%4)...)
	if got := dump(t, append(data, next...), false); len(got) != 3 || !strings.HasPrefix(got[1], "/first ") || !strings.HasPrefix(got[2], "/next ") {
		t.Errorf("got %q", got)
	}
	// Directly followed by another part, which is taken as lz4 data.
	if _, err := Unpack(append(append([]byte{}, stream...), next...), false); err == nil {
		t.Error("lz4 data followed by an archive unpacked")
	}
}

// TestDeviceNumbers checks that device numbers beyond Linux's 12-bit major
// and 20-bit minor numbers wrap, as of MKDEV() of 32 bits.
func TestDeviceNumbers(t *testing.T) {
	for _, c := range []struct{ in, want [2]uint32 }{
		{[2]uint32{5, 1}, [2]uint32{5, 1}},
		{[2]uint32{4095, 1<<20 - 1}, [2]uint32{4095, 1<<20 - 1}},
		{[2]uint32{4096, 1 << 20}, [2]uint32{1, 0}},
		{[2]uint32{1<<12 + 1, 1<<20 + 3}, [2]uint32{1, 3}},
	} {
		if got := deviceNumbers(c.in[0], c.in[1]); got != c.want {
			t.Errorf("%d:%d: got %d:%d, want %d:%d", c.in[0], c.in[1], got[0], got[1], c.want[0], c.want[1])
		}
	}
}
