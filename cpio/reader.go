// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package cpio reads and writes cpio archives in the formats used for Linux
// initramfs images: newc and crc (which Linux supports), and odc (read only).
package cpio

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

// Format is the format of a cpio archive.
type Format string

// The supported formats.
const (
	FormatNewc Format = "newc"
	FormatCRC  Format = "crc"
	FormatODC  Format = "odc"
)

// Trailer is the name of the entry ending an archive.
const Trailer = "TRAILER!!!"

// ErrTruncated reports incomplete archive data.
var ErrTruncated = errors.New("truncated cpio archive")

// TruncatedError is the error of Read of an archive truncated in an entry,
// which is ErrTruncated. The entries before it are whole, and end at Whole,
// where reading may resume once more data follows, as Read reads what's
// there as it reads an archive starting there.
type TruncatedError struct {
	Whole int64
}

func (e *TruncatedError) Error() string { return ErrTruncated.Error() }

// Is reports whether target is ErrTruncated.
func (e *TruncatedError) Is(target error) bool { return target == ErrTruncated }

// ErrChecksum is returned when the data of an entry in the crc format doesn't
// match its checksum.
var ErrChecksum = errors.New("bad cpio data checksum")

// Type is the file type of an entry.
type Type int

// The file types, in the order of their mode bits.
const (
	TypeUnknown Type = iota
	TypeFile
	TypeDir
	TypeSymlink
	TypeChar
	TypeBlock
	TypeFIFO
	TypeSocket
)

// The file type bits of modes.
const (
	ModeType   = 0o170000
	modeFIFO   = 0o010000
	modeChar   = 0o020000
	modeDir    = 0o040000
	modeBlock  = 0o060000
	modeFile   = 0o100000
	modeLink   = 0o120000
	modeSocket = 0o140000
)

var typeNames = map[Type]string{
	TypeUnknown: "unknown",
	TypeFile:    "file",
	TypeDir:     "dir",
	TypeSymlink: "symlink",
	TypeChar:    "char",
	TypeBlock:   "block",
	TypeFIFO:    "fifo",
	TypeSocket:  "socket",
}

func (t Type) String() string { return typeNames[t] }

// MarshalText makes types marshal as their names, e.g. in JSON.
func (t Type) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// TypeOf returns the file type of the given mode.
func TypeOf(mode uint32) Type {
	switch mode & ModeType {
	case modeFile:
		return TypeFile
	case modeDir:
		return TypeDir
	case modeLink:
		return TypeSymlink
	case modeChar:
		return TypeChar
	case modeBlock:
		return TypeBlock
	case modeFIFO:
		return TypeFIFO
	case modeSocket:
		return TypeSocket
	}
	return TypeUnknown
}

// Entry is an entry (header) of a cpio archive.
type Entry struct {
	// Name is the name as stored, up to its first NUL (as Linux takes it),
	// which may contain any other bytes.
	Name string
	// NameTooLong is whether the name is longer than PATH_MAX (with its
	// NUL), which isn't read (Name is empty), and of which Linux skips the
	// entry.
	NameTooLong bool
	// NameUnread is whether Linux skips the entry without reading its name
	// (do_header()): of a name of no or more than PATH_MAX bytes, of a
	// symlink target longer than PATH_MAX, or of data where entries of its
	// type (but files and symlinks) have none. Only names Linux reads are
	// required to end with a NUL, and taken as the trailer.
	NameUnread bool
	Mode       uint32
	UID        uint32
	GID        uint32
	Nlink      uint32
	Mtime      int64
	Size       int64
	Inode      uint32
	DevMajor   uint32
	DevMinor   uint32
	RdevMajor  uint32
	RdevMinor  uint32
	// Check is the checksum of the data (the sum of its bytes) if HasCheck,
	// which entries in the crc format have.
	Check    uint32
	HasCheck bool

	// DataOffset is the offset of the entry's data in the source of the
	// archive, for reading it with Data.
	DataOffset int64
}

// Type returns the file type of the entry.
func (e *Entry) Type() Type { return TypeOf(e.Mode) }

// Path returns the path of the entry as Linux unpacks it: cleaned, and
// relative to the root ("" for the root itself).
func (e *Entry) Path() string {
	p := strings.TrimLeft(path.Clean("/"+e.Name), "/")
	return p
}

// Archive is a parsed cpio archive.
type Archive struct {
	// Offset is the offset of the archive in its source, and Size its size
	// up to and including the trailer entry, or else the last entry (without
	// any padding after it).
	Offset int64
	Size   int64
	// Trailer is whether the archive ends with a trailer entry, which Linux
	// takes to be optional, resetting the hard links of the archives that
	// follow.
	Trailer bool
	Format  Format
	Entries []Entry

	src io.ReaderAt
}

// Data returns a reader bounded to the entry data, without checksum checks.
func (a *Archive) Data(e *Entry) *io.SectionReader {
	return io.NewSectionReader(a.src, e.DataOffset, e.Size)
}

// CheckedData reads entry data and returns ErrChecksum at EOF if a supplied
// checksum does not match.
func (a *Archive) CheckedData(e *Entry) io.Reader {
	if !e.HasCheck {
		return a.Data(e)
	}
	return &checkReader{r: a.Data(e), want: e.Check}
}

type checkReader struct {
	r    io.Reader
	sum  uint32
	want uint32
}

func (r *checkReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	for _, b := range p[:n] {
		r.sum += uint32(b)
	}
	if err == io.EOF && r.sum != r.want {
		return n, ErrChecksum
	}
	return n, err
}

// ReadAll reads the entire entry without checksum checks.
func (a *Archive) ReadAll(e *Entry) ([]byte, error) {
	data := make([]byte, e.Size)
	if _, err := io.ReadFull(a.Data(e), data); err != nil {
		return nil, ErrTruncated
	}
	return data, nil
}

// HeaderError is returned for invalid headers.
type HeaderError struct {
	Offset int64
	// Reason tells what's invalid, unless empty.
	Reason string
}

func (e *HeaderError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("invalid cpio header at offset %d: %s", e.Offset, e.Reason)
	}
	return fmt.Sprintf("invalid cpio header at offset %d", e.Offset)
}

// The field names of newc/crc headers after the magic, each 8 hex digits.
var newcFields = [...]string{
	"ino", "mode", "uid", "gid", "nlink", "mtime", "filesize", "devmajor",
	"devminor", "rdevmajor", "rdevminor", "namesize", "check",
}

// The field names and sizes of odc headers after the magic, in octal digits.
var odcFields = [...]struct {
	name string
	size int
}{
	{"dev", 6}, {"ino", 6}, {"mode", 6}, {"uid", 6}, {"gid", 6},
	{"nlink", 6}, {"rdev", 6}, {"mtime", 11}, {"namesize", 6},
	{"filesize", 11},
}

// The maximum name size, including the terminating NUL, as for PATH_MAX,
// beyond which Linux skips entries when unpacking an initramfs (do_header()),
// and of which names aren't read.
const maxNameSize = 4096

// byteAt returns the byte at the given offset of r.
func byteAt(r io.ReaderAt, offset int64) (byte, error) {
	var b [1]byte
	_, err := r.ReadAt(b[:], offset)
	return b[0], err
}

// skipZeros returns the offset of the first byte other than zero at or after
// the given offset of r, which has the given size, or the size.
func skipZeros(r io.ReaderAt, size, offset int64) (int64, error) {
	buf := make([]byte, 4096)
	for offset < size {
		n, err := r.ReadAt(buf[:min(int64(len(buf)), size-offset)], offset)
		if i := bytes.IndexFunc(buf[:n], func(c rune) bool { return c != 0 }); i >= 0 {
			return offset + int64(i), nil
		}
		offset += int64(n)
		if err != nil && err != io.EOF {
			return 0, err
		}
		if n == 0 {
			break
		}
	}
	return offset, nil
}

// Read parses the archive at the given offset of r, which has the given size,
// up to its trailer entry, or else, as Linux takes the trailer to be
// optional, up to the last entry followed by what isn't an entry (as
// compressed data, or the end). Zero padding after entries is skipped, as
// Linux does (do_reset()). Without a trailer, a switch between odc and newc
// or crc also ends it, as Linux takes each header's magic on its own, and
// stops at an odc header. It returns a *TruncatedError if the archive is
// truncated, and a *HeaderError for invalid headers. It takes no context,
// and reads all of a run of zero padding. To stop it sooner, give an r that
// fails once canceled.
func Read(r io.ReaderAt, size, offset int64) (*Archive, error) {
	a := &Archive{Offset: offset, src: r}
	pos := offset

	// The names and data are padded to the alignment, relative to the start
	// of the archive.
	pad := func(n int64, align int64) int64 {
		return n + (align-(n-offset)%align)%align
	}

	for first := true; ; first = false {
		if !first {
			// After an entry, zero padding is skipped, after which the
			// archive ends if no entry follows.
			next, err := skipZeros(r, size, pos)
			if err != nil {
				return nil, err
			}
			if next >= size {
				a.Size = pos - offset
				return a, nil
			}
			if b, err := byteAt(r, next); err != nil {
				return nil, err
			} else if b != '0' {
				a.Size = pos - offset
				return a, nil
			}
			if a.Format != FormatODC && (next-offset)%4 != 0 {
				return nil, &HeaderError{Offset: next, Reason: "not 4-byte aligned after zero padding"}
			}
			magic := make([]byte, 6)
			if n, _ := r.ReadAt(magic, next); n == len(magic) && (string(magic) == "070707") != (a.Format == FormatODC) {
				a.Size = pos - offset
				return a, nil
			}
			pos = next
		}
		// Where the entry starts, after those whole.
		start := pos
		truncated := &TruncatedError{Whole: start}
		magic := make([]byte, 6)
		if _, err := r.ReadAt(magic, pos); err != nil {
			return nil, truncated
		}

		var fields map[string]uint64
		var headerSize, align int64
		switch string(magic) {
		case "070701", "070702":
			headerSize, align = 110, 4
			header := make([]byte, 104)
			if _, err := r.ReadAt(header, pos+6); err != nil {
				return nil, truncated
			}
			fields = make(map[string]uint64, len(newcFields))
			for i, name := range newcFields {
				v, err := strconv.ParseUint(string(header[8*i:8*i+8]), 16, 32)
				if err != nil {
					return nil, &HeaderError{Offset: pos}
				}
				fields[name] = v
			}
			if a.Format == "" {
				a.Format = FormatNewc
				if string(magic) == "070702" {
					a.Format = FormatCRC
				}
			}
		case "070707":
			headerSize, align = 76, 1
			header := make([]byte, 70)
			if _, err := r.ReadAt(header, pos+6); err != nil {
				return nil, truncated
			}
			fields = make(map[string]uint64, len(odcFields))
			start := 0
			for _, f := range odcFields {
				v, err := strconv.ParseUint(string(header[start:start+f.size]), 8, 64)
				if err != nil {
					return nil, &HeaderError{Offset: pos}
				}
				fields[f.name] = v
				start += f.size
			}
			// The old 16-bit device number encoding.
			fields["rdevmajor"] = fields["rdev"] >> 8
			fields["rdevminor"] = fields["rdev"] & 0xff
			if a.Format == "" {
				a.Format = FormatODC
			}
		default:
			return nil, &HeaderError{Offset: pos}
		}

		nameSize := int64(fields["namesize"])
		if nameSize > size-pos-headerSize {
			return nil, truncated
		}
		// Linux reads the names (do_name(), do_symlink()) but of the entries
		// it skips (see Entry.NameUnread).
		t, fileSize := TypeOf(uint32(fields["mode"])), int64(fields["filesize"])
		named := nameSize > 0 && nameSize <= maxNameSize &&
			(t == TypeSymlink && fileSize <= maxNameSize || t == TypeFile || fileSize == 0)
		var name []byte
		if nameSize <= maxNameSize {
			name = make([]byte, nameSize)
			if _, err := r.ReadAt(name, pos+headerSize); err != nil {
				return nil, truncated
			}
			// Linux fails for names it reads not ending with a NUL.
			if named && name[nameSize-1] != 0 {
				return nil, &HeaderError{Offset: pos, Reason: "name not ending with a NUL"}
			}
			name, _, _ = bytes.Cut(name, []byte{0})
		}
		pos = pad(pos+headerSize+nameSize, align)

		e := Entry{
			Name:        string(name),
			NameTooLong: nameSize > maxNameSize,
			NameUnread:  !named,
			Mode:        uint32(fields["mode"]),
			UID:         uint32(fields["uid"]),
			GID:         uint32(fields["gid"]),
			Nlink:       uint32(fields["nlink"]),
			Mtime:       int64(fields["mtime"]),
			Size:        int64(fields["filesize"]),
			Inode:       uint32(fields["ino"]),
			DevMajor:    uint32(fields["devmajor"]),
			DevMinor:    uint32(fields["devminor"]),
			RdevMajor:   uint32(fields["rdevmajor"]),
			RdevMinor:   uint32(fields["rdevminor"]),
			Check:       uint32(fields["check"]),
			HasCheck:    string(magic) == "070702",
			DataOffset:  pos,
		}
		// Linux only checks for the trailer of names it reads in do_name(),
		// so that neither one (normally of mode 0) of data, nor a symlink
		// (which goes to do_symlink()) is one.
		if e.Name == Trailer && named && t != TypeSymlink {
			// Of which data is skipped, as Linux does.
			pos = pad(pos+e.Size, align)
			if pos > size {
				return nil, truncated
			}
			a.Size = pos - offset
			a.Trailer = true
			return a, nil
		}

		pos = pad(pos+e.Size, align)
		if pos > size {
			return nil, truncated
		}
		a.Entries = append(a.Entries, e)
	}
}
