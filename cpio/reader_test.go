// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package cpio

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
)

// newcEntry returns a newc entry, padded to 4 bytes (as when the archive
// starts at a multiple of 4).
func newcEntry(name string, mode uint32, data []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		7, mode, 1, 2, 1, 1700000000, len(data), 0, 0, 5, 1, len(name)+1, 0)
	b.WriteString(name + "\x00")
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	b.Write(data)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

func odcEntry(name string, mode uint32, data []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o",
		0, 7, mode, 1, 2, 1, 0x0501, 1700000000, len(name)+1, len(data))
	b.WriteString(name + "\x00")
	b.Write(data)
	return b.Bytes()
}

func TestReadNewc(t *testing.T) {
	var arc []byte
	arc = append(arc, newcEntry(".", 0o40755, nil)...)
	arc = append(arc, newcEntry("dir/file", 0o100644, []byte("hello\n"))...)
	arc = append(arc, newcEntry("link", 0o120777, []byte("dir/file"))...)
	arc = append(arc, newcEntry(Trailer, 0, nil)...)
	// Data after the archive must not be part of it.
	src := append(append([]byte{}, arc...), "garbage"...)

	a, err := Read(bytes.NewReader(src), int64(len(src)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.Format != FormatNewc || a.Size != int64(len(arc)) || len(a.Entries) != 3 {
		t.Fatalf("got format %s, size %d, %d entries", a.Format, a.Size, len(a.Entries))
	}

	want := []struct {
		name, path string
		typ        Type
		data       string
	}{
		{".", "", TypeDir, ""},
		{"dir/file", "dir/file", TypeFile, "hello\n"},
		{"link", "link", TypeSymlink, "dir/file"},
	}
	for i, w := range want {
		e := &a.Entries[i]
		data, err := a.ReadAll(e)
		if err != nil {
			t.Fatal(err)
		}
		if e.Name != w.name || e.Path() != w.path || e.Type() != w.typ || string(data) != w.data {
			t.Errorf("entry %d: got %q %q %s %q", i, e.Name, e.Path(), e.Type(), data)
		}
		if e.UID != 1 || e.GID != 2 || e.Mtime != 1700000000 || e.RdevMajor != 5 || e.RdevMinor != 1 {
			t.Errorf("entry %d: wrong metadata: %+v", i, e)
		}
	}
}

func TestReadAtOffset(t *testing.T) {
	arc := append(newcEntry("f", 0o100644, []byte("x")), newcEntry(Trailer, 0, nil)...)
	src := append(make([]byte, 512), arc...)
	a, err := Read(bytes.NewReader(src), int64(len(src)), 512)
	if err != nil {
		t.Fatal(err)
	}
	if a.Offset != 512 || a.Size != int64(len(arc)) || a.Entries[0].Name != "f" {
		t.Fatalf("got offset %d, size %d, %+v", a.Offset, a.Size, a.Entries)
	}
}

func TestReadODC(t *testing.T) {
	var arc []byte
	arc = append(arc, odcEntry("a", 0o100600, []byte("abc"))...)
	arc = append(arc, odcEntry("dev/console", 0o20600, nil)...)
	arc = append(arc, odcEntry(Trailer, 0, nil)...)

	a, err := Read(bytes.NewReader(arc), int64(len(arc)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.Format != FormatODC || a.Size != int64(len(arc)) || len(a.Entries) != 2 {
		t.Fatalf("got format %s, size %d, %d entries", a.Format, a.Size, len(a.Entries))
	}
	if data, _ := a.ReadAll(&a.Entries[0]); string(data) != "abc" {
		t.Errorf("got data %q", data)
	}
	if e := a.Entries[1]; e.Type() != TypeChar || e.RdevMajor != 5 || e.RdevMinor != 1 {
		t.Errorf("got %+v", e)
	}
}

// TestReadFormatChange checks that a switch between odc and newc or crc ends
// an archive without a trailer, both ways, as Linux takes each header's magic
// on its own, and that newc and crc mix in one archive.
func TestReadFormatChange(t *testing.T) {
	for desc, c := range map[string]struct {
		first, second []byte
	}{
		"odc after newc": {newcEntry("a", 0o100644, []byte("x")), odcEntry("o", 0o100644, nil)},
		"newc after odc": {odcEntry("o", 0o100644, []byte("xyz")), newcEntry("a", 0o100644, nil)},
	} {
		data := slices.Concat(c.first, c.second)
		a, err := Read(bytes.NewReader(data), int64(len(data)), 0)
		if err != nil {
			t.Fatalf("%s: %v", desc, err)
		}
		if len(a.Entries) != 1 || a.Size != int64(len(c.first)) || a.Trailer {
			t.Errorf("%s: %d entries, size %d, trailer %v", desc, len(a.Entries), a.Size, a.Trailer)
		}
	}
	// Of newc and crc, it's one archive.
	crc := newcEntry("c", 0o100644, nil)
	copy(crc, "070702")
	data := slices.Concat(newcEntry("a", 0o100644, nil), crc)
	if a, err := Read(bytes.NewReader(data), int64(len(data)), 0); err != nil || len(a.Entries) != 2 {
		t.Errorf("newc and crc: %+v, %v", a, err)
	}
}

// TestReadTruncatedWhole checks that a *TruncatedError of an archive
// truncated in an entry gives where the entries before it end, from where
// it reads as from the archive's start once whole.
func TestReadTruncatedWhole(t *testing.T) {
	first, second := newcEntry("a", 0o100644, []byte("data")), newcEntry("b", 0o100644, []byte("more"))
	data := slices.Concat(first, second, newcEntry(Trailer, 0, nil))
	_, err := Read(bytes.NewReader(data[:len(first)+20]), int64(len(first)+20), 0)
	var te *TruncatedError
	if !errors.As(err, &te) || !errors.Is(err, ErrTruncated) || te.Whole != int64(len(first)) {
		t.Fatalf("got %v", err)
	}
	a, err := Read(bytes.NewReader(data), int64(len(data)), te.Whole)
	if err != nil || len(a.Entries) != 1 || a.Entries[0].Name != "b" || !a.Trailer {
		t.Errorf("resumed: %+v, %v", a, err)
	}
}

func TestCheckedData(t *testing.T) {
	entry := func(check uint32) []byte {
		var b bytes.Buffer
		fmt.Fprintf(&b, "070702%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			7, 0o100644, 0, 0, 1, 0, 3, 0, 0, 0, 0, 2, check)
		b.WriteString("f\x00a\xff\x80\x00")
		return append(b.Bytes(), newcEntry(Trailer, 0, nil)...)
	}
	// The sum of the bytes as unsigned, as GNU cpio and Linux take them.
	signed := int32('a') - 1 - 128
	signedSum := uint32(signed)
	for check, want := range map[uint32]error{'a' + 0xff + 0x80: nil, signedSum: ErrChecksum, 1: ErrChecksum} {
		arc := entry(check)
		a, err := Read(bytes.NewReader(arc), int64(len(arc)), 0)
		if err != nil || a.Format != FormatCRC || !a.Entries[0].HasCheck {
			t.Fatalf("got %+v, %v", a, err)
		}
		data, err := io.ReadAll(a.CheckedData(&a.Entries[0]))
		if string(data) != "a\xff\x80" || err != want {
			t.Errorf("check %d: got %q, %v", check, data, err)
		}
	}
}

func TestPath(t *testing.T) {
	for name, want := range map[string]string{
		".":         "",
		"./":        "",
		"./a/b":     "a/b",
		"/abs":      "abs",
		"../../etc": "etc",
		"a/../../b": "b",
		"a//b/":     "a/b",
	} {
		e := Entry{Name: name}
		if got := e.Path(); got != want {
			t.Errorf("Path of %q: got %q, want %q", name, got, want)
		}
	}
}

func TestReadErrors(t *testing.T) {
	arc := append(newcEntry("f", 0o100644, []byte("data")), newcEntry(Trailer, 0, nil)...)

	for _, n := range []int{0, 3, 50, 120, len(arc) - 1} {
		_, err := Read(bytes.NewReader(arc[:n]), int64(n), 0)
		if !errors.Is(err, ErrTruncated) {
			t.Errorf("truncated to %d: got %v", n, err)
		}
	}

	bad := append([]byte("070799"), arc[6:]...)
	var herr *HeaderError
	if _, err := Read(bytes.NewReader(bad), int64(len(bad)), 0); !errors.As(err, &herr) {
		t.Errorf("bad magic: got %v", err)
	}
	bad = append([]byte{}, arc...)
	bad[10] = 'z'
	if _, err := Read(bytes.NewReader(bad), int64(len(bad)), 0); !errors.As(err, &herr) {
		t.Errorf("bad hex: got %v", err)
	}

	// A name size beyond the input, or beyond the limit, fails before
	// allocating the name.
	bad = append([]byte{}, arc...)
	copy(bad[94:102], "00000FFF")
	r := &smallReader{Reader: bytes.NewReader(bad), max: len(bad)}
	if _, err := Read(r, int64(len(bad)), 0); !errors.Is(err, ErrTruncated) || r.tooLarge {
		t.Errorf("name beyond input: got %v", err)
	}
	// Beyond the limit, as Linux skips the entry, it's marked, without
	// reading the name.
	bad = append(append([]byte{}, arc...), make([]byte, 1<<20)...)
	copy(bad[94:102], "00001001")
	r = &smallReader{Reader: bytes.NewReader(bad), max: maxNameSize}
	if a, err := Read(r, int64(len(bad)), 0); err != nil || r.tooLarge || len(a.Entries) != 1 || !a.Entries[0].NameTooLong || a.Entries[0].Name != "" {
		t.Errorf("name beyond limit: got %+v, %v", a, err)
	}
}

// smallReader records reads into buffers larger than max.
type smallReader struct {
	*bytes.Reader
	max      int
	tooLarge bool
}

func (r *smallReader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) > r.max {
		r.tooLarge = true
	}
	return r.Reader.ReadAt(p, off)
}

// TestReadAsLinux checks reading what Linux accepts: archives without
// trailers, zero padding between entries, data of trailers, and names up to
// their first NUL.
func TestReadAsLinux(t *testing.T) {
	a := newcEntry("a", 0o100644, []byte("x"))
	b := newcEntry("b", 0o100644, nil)
	trailer := newcEntry(Trailer, 0, nil)
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	symlinkTrailer := newcEntry(Trailer, 0o120777, nil)
	symlinkTrailerOfData := newcEntry(Trailer, 0o120777, []byte("x"))
	// A dir of data, with the name size taken without the NUL.
	skipped := newcEntry("abc", 0o40755, []byte("x"))
	copy(skipped[94:102], "00000003")
	for desc, c := range map[string]struct {
		data    []byte
		names   []string
		size    int
		trailer bool
	}{
		"no trailer":            {a, []string{"a"}, len(a), false},
		"no trailer, then gzip": {cat(a, []byte{0x1f, 0x8b, 8}), []string{"a"}, len(a), false},
		"no trailer, zeros":     {cat(a, make([]byte, 9)), []string{"a"}, len(a), false},
		"zeros between entries": {cat(a, make([]byte, 8), b, trailer), []string{"a", "b"}, len(a) + 8 + len(b) + len(trailer), true},
		// Of mode 0, as usual, it's not one, as Linux skips it, but of a
		// regular file, its data is skipped.
		"trailer with data":         {cat(a, newcEntry(Trailer, 0, []byte("junk")), b, trailer), []string{"a", Trailer, "b"}, len(a) + len(newcEntry(Trailer, 0, []byte("junk"))) + len(b) + len(trailer), true},
		"regular trailer with data": {cat(a, newcEntry(Trailer, 0o100000, []byte("junk")), b), []string{"a"}, len(a) + len(newcEntry(Trailer, 0o100000, []byte("junk"))), true},
		"name with a NUL":           {cat(newcEntry("c\x00d", 0o100644, nil), trailer), []string{"c"}, len(newcEntry("c\x00d", 0o100644, nil)) + len(trailer), true},
		// As Linux takes symlinks to do_symlink(), not do_name().
		"symlink trailer":         {cat(symlinkTrailer, b, trailer), []string{Trailer, "b"}, len(symlinkTrailer) + len(b) + len(trailer), true},
		"symlink trailer of data": {cat(symlinkTrailerOfData, b), []string{Trailer, "b"}, len(symlinkTrailerOfData) + len(b), false},
		// Of an entry Linux skips without reading its name.
		"unterminated name of a skipped entry": {cat(skipped, b), []string{"abc", "b"}, len(skipped) + len(b), false},
	} {
		arc, err := Read(bytes.NewReader(c.data), int64(len(c.data)), 0)
		if err != nil {
			t.Errorf("%s: %v", desc, err)
			continue
		}
		var names []string
		for _, e := range arc.Entries {
			names = append(names, e.Name)
		}
		if !slices.Equal(names, c.names) || arc.Size != int64(c.size) || arc.Trailer != c.trailer {
			t.Errorf("%s: got %q, size %d (want %d), trailer %v", desc, names, arc.Size, c.size, arc.Trailer)
		}
	}

	// Linux fails for names not ending with a NUL, and entries after zero
	// padding that aren't 4-byte aligned.
	unterminated := append([]byte{}, a...)
	copy(unterminated[94:102], "00000001")
	unaligned := cat(a, make([]byte, 3), b)
	for desc, data := range map[string][]byte{"unterminated name": unterminated, "unaligned": unaligned} {
		var herr *HeaderError
		if _, err := Read(bytes.NewReader(data), int64(len(data)), 0); !errors.As(err, &herr) || herr.Reason == "" {
			t.Errorf("%s: got %v", desc, err)
		}
	}

	// A read error after an entry doesn't end the archive.
	data := cat(a, b, trailer)
	if _, err := Read(byteErrReader{bytes.NewReader(data)}, int64(len(data)), 0); !errors.Is(err, errRead) {
		t.Errorf("read error: got %v", err)
	}
}

var errRead = errors.New("read error")

// byteErrReader fails reads of single bytes.
type byteErrReader struct{ r io.ReaderAt }

func (r byteErrReader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 1 {
		return 0, errRead
	}
	return r.r.ReadAt(p, off)
}
