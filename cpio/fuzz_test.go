// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package cpio

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"testing"
)

func FuzzRead(f *testing.F) {
	newc := append(newcEntry(".", 0o40755, nil), newcEntry("dir/file", 0o100644, []byte("hello\n"))...)
	newc = append(newc, newcEntry("link", 0o120777, []byte("dir/file"))...)
	f.Add(append(newc, newcEntry(Trailer, 0, nil)...), int64(0))
	odc := append(odcEntry("a", 0o100600, []byte("abc")), odcEntry(Trailer, 0, nil)...)
	f.Add(odc, int64(0))
	f.Add(append(make([]byte, 4), odc...), int64(4))
	f.Fuzz(func(t *testing.T, data []byte, offset int64) {
		if offset < 0 || offset > int64(len(data)) {
			return
		}
		readAll(t, data, offset)
	})
}

// FuzzReadFields reads archives of headers of any field values, in valid
// digits, which mutating archives rarely gets past, followed by names and
// data of other sizes than the headers may claim. Each entry is given by its
// 13 newc fields (4 bytes each, of which odc takes those it has, in octal),
// the sizes of its name and data (a byte each), and their bytes. A trailer
// ends the archive.
func FuzzReadFields(f *testing.F) {
	entry := func(fields [13]uint32, name, data string) []byte {
		var b []byte
		for _, v := range fields {
			b = binary.LittleEndian.AppendUint32(b, v)
		}
		return append(append(append(b, byte(len(name)), byte(len(data))), name...), data...)
	}
	f.Add(true, entry([13]uint32{1, 0o100644, 0, 0, 1, 0, 2, 0, 0, 0, 0, 2, 0}, "f\x00", "hi"))
	f.Add(false, entry([13]uint32{1, 0o40755, 0, 0, 2, 0, 0, 0, 0, 0, 0, 2, 0}, "d\x00", ""))
	f.Fuzz(func(t *testing.T, newc bool, raw []byte) {
		next := func(n int) []byte {
			n = min(n, len(raw))
			b := raw[:n]
			raw = raw[n:]
			return b
		}
		var b bytes.Buffer
		header := func(v [13]uint32) {
			if newc {
				b.WriteString("070701")
				for _, x := range v {
					fmt.Fprintf(&b, "%08X", x)
				}
				return
			}
			// dev, ino, mode, uid, gid, nlink, rdev, mtime, namesize and
			// filesize, of 6 or 11 octal digits.
			fmt.Fprintf(&b, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o",
				v[7]&0o777777, v[0]&0o777777, v[1]&0o777777, v[2]&0o777777, v[3]&0o777777,
				v[4]&0o777777, v[9]&0o777777, v[5], v[11]&0o777777, v[6])
		}
		pad := func() {
			if newc {
				b.Write(make([]byte, (4-b.Len()%4)%4))
			}
		}
		for len(raw) >= 54 {
			var v [13]uint32
			for i := range v {
				v[i] = binary.LittleEndian.Uint32(next(4))
			}
			sizes := next(2)
			header(v)
			b.Write(next(int(sizes[0])))
			pad()
			b.Write(next(int(sizes[1])))
			pad()
		}
		header([13]uint32{11: uint32(len(Trailer) + 1)})
		b.WriteString(Trailer + "\x00")
		pad()
		readAll(t, b.Bytes(), 0)
	})
}

// readAll reads the archive at the given offset of data, and all its entries'
// data, checking that they're within it.
func readAll(t *testing.T, data []byte, offset int64) {
	a, err := Read(bytes.NewReader(data), int64(len(data)), offset)
	if err != nil {
		return
	}
	end := a.Offset + a.Size
	if a.Offset != offset || end > int64(len(data)) {
		t.Fatalf("archive at %d of size %d, of %d bytes", a.Offset, a.Size, len(data))
	}
	for i := range a.Entries {
		e := &a.Entries[i]
		if e.Size < 0 || e.DataOffset < offset || e.DataOffset+e.Size > end {
			t.Fatalf("entry %q of %d bytes at %d, beyond the archive", e.Name, e.Size, e.DataOffset)
		}
		_ = e.Path()
		_ = e.Type()
		if d, err := a.ReadAll(e); err != nil || int64(len(d)) != e.Size {
			t.Fatalf("entry %q: read %d of %d bytes: %v", e.Name, len(d), e.Size, err)
		}
		if d, err := io.ReadAll(a.CheckedData(e)); int64(len(d)) != e.Size || err != nil && err != ErrChecksum {
			t.Fatalf("entry %q: read %d of %d checked bytes: %v", e.Name, len(d), e.Size, err)
		}
	}
}
