// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package initrd reads Linux initramfs images, i.e. any mix of uncompressed
// cpio archives and compressed streams of cpio archives, optionally zero
// padded, as Linux accepts (see init/initramfs.c).
package initrd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"pxy.se/go/initrd/cpio"
)

// Part is an uncompressed cpio archive or a compressed stream (of archives) of
// an initrd.
type Part struct {
	Offset int64
	Size   int64
	// Compression is empty for an uncompressed archive.
	Compression      string
	UncompressedSize int64
	// Archives are the archives of the part. Their offsets are in the
	// decompressed data for compressed parts.
	Archives []*cpio.Archive
}

// Initrd is a parsed initrd. Its archives' data is read from where Read
// read it, and the temporaries of its compressed parts.
type Initrd struct {
	Size  int64
	Parts []Part
	// StoppedAtODC is whether reading stopped at an archive of the odc
	// format (see Options.StopAtODC), after the archives of Parts.
	StoppedAtODC bool
}

// Archives returns all archives of the initrd, in order.
func (i *Initrd) Archives() []*cpio.Archive {
	var archives []*cpio.Archive
	for _, p := range i.Parts {
		archives = append(archives, p.Archives...)
	}
	return archives
}

// Temp is where a compressed part is decompressed to, written from its
// start, and read from then, as long as the part's archives are.
type Temp interface {
	io.Writer
	io.ReaderAt
}

// Options are the options of ReadWith.
type Options struct {
	// StopAtODC makes ReadWith return the archives before the first of the
	// odc format, as Linux stops unpacking there, and set
	// Initrd.StoppedAtODC. A compressed stream holding one is still
	// decompressed whole, and its errors still fail ReadWith.
	StopAtODC bool
	// MaxWindow is the largest dictionary, or window, a stream compressed
	// with lzma, xz or zstd may declare, as a limit of the memory
	// decompressing it takes. A stream declaring a larger one fails, with
	// an *lzma.ErrDictSize, or of zstd with zstd.ErrWindowSizeExceeded or
	// zstd.ErrDecoderSizeExceeded. A damaged zstd block that exceeds its
	// size limit returns none of these. Zero, or less, leaves each
	// decompressor's own default limit, of 2 GiB-1 for lzma, none for xz
	// and 512 MiB for zstd. A limit beyond what a format can declare is
	// none, and one below the least it can declare is that least.
	MaxWindow int64
}

// Read parses the initrd in r, which has the given size. Each compressed
// part is decompressed to a temporary newTemp returns, which the caller
// owns, as the part's archives read from it, and closes, also of a Read
// that fails. They are made and written one at a time. It stops with the
// cause of ctx once ctx is done.
func Read(ctx context.Context, r io.ReaderAt, size int64, newTemp func() (Temp, error)) (*Initrd, error) {
	return ReadWith(ctx, r, size, newTemp, Options{})
}

// ReadWith is Read with the given options.
func ReadWith(ctx context.Context, r io.ReaderAt, size int64, newTemp func() (Temp, error), opts Options) (*Initrd, error) {
	i := &Initrd{Size: size}
	offset := int64(0)
	for {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		typ, off, err := identify(ctx, r, size, offset)
		if err != nil {
			return nil, err
		}
		switch typ {
		case "":
			// Not of a context done once all was read.
			if err := context.Cause(ctx); err != nil {
				return nil, err
			}
			return i, nil
		case "cpio":
			if opts.StopAtODC && isODC(r, off) {
				i.StoppedAtODC = true
				return i, nil
			}
			a, err := readArchive(ctx, r, size, off)
			if err != nil {
				return nil, fmt.Errorf("cpio archive at offset %d: %w", off, err)
			}
			i.Parts = append(i.Parts, Part{
				Offset:           off,
				Size:             a.Size,
				UncompressedSize: a.Size,
				Archives:         []*cpio.Archive{a},
			})
			offset = off + a.Size
		default:
			part, odc, err := readCompressed(ctx, r, size, off, typ, newTemp, opts)
			if err != nil {
				return nil, fmt.Errorf("%s data at offset %d: %w", typ, off, err)
			}
			i.Parts = append(i.Parts, *part)
			if odc {
				i.StoppedAtODC = true
				return i, nil
			}
			offset = part.Offset + part.Size
		}
	}
}

// readArchive reads the archive at the given offset of r, which has the
// given size, as cpio.Read does, but stops with the cause of ctx once ctx is
// done, also in long zero padding. The archive then reads from r as it is.
func readArchive(ctx context.Context, r io.ReaderAt, size, offset int64) (*cpio.Archive, error) {
	cr := &contextReaderAt{ctx: ctx, r: r}
	a, err := cpio.Read(cr, size, offset)
	cr.ctx = nil
	if err != nil {
		// As cpio.Read takes errors of reading in an entry for its end.
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
	}
	return a, err
}

// contextReaderAt reads r, failing with the cause of ctx once ctx is done,
// if ctx is set.
type contextReaderAt struct {
	ctx context.Context
	r   io.ReaderAt
}

func (c *contextReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if c.ctx != nil {
		if err := context.Cause(c.ctx); err != nil {
			return 0, err
		}
	}
	return c.r.ReadAt(p, off)
}

// cpioMagic is the start of the magic of cpio headers of every format.
const cpioMagic = "07070"

// isODC returns whether the cpio header at offset of r is of the odc
// format.
func isODC(r io.ReaderAt, offset int64) bool {
	magic := make([]byte, 6)
	n, _ := r.ReadAt(magic, offset)
	return string(magic[:n]) == "070707"
}

// sizedTemp counts what is written to a Temp, as its size.
type sizedTemp struct {
	Temp
	size int64
}

func (t *sizedTemp) Write(p []byte) (int, error) {
	n, err := t.Temp.Write(p)
	t.size += int64(n)
	return n, err
}

// readCompressed decompresses the compressed stream at the given offset of r,
// which has the given size, into a temporary, and reads its archives. A cpio
// archive may continue in the following streams of the same compression (as
// when parts of it are compressed separately), so these are also
// decompressed until the archives are whole, though Linux fails at the end
// of the first. With opts.StopAtODC, the archives end at one of the odc
// format, and it returns whether they did.
func readCompressed(ctx context.Context, r io.ReaderAt, size, offset int64, compression string, newTemp func() (Temp, error), opts Options) (*Part, bool, error) {
	t, err := newTemp()
	if err != nil {
		return nil, false, err
	}
	tmp := &sizedTemp{Temp: t}

	start := offset
	var end int64
	// Where the archives decompressed are whole up to, for checking for a
	// truncated one to only read on from there.
	whole := int64(0)
	for {
		if end, err = DecompressWith(ctx, r, size, offset, compression, tmp, opts); err != nil {
			return nil, false, err
		}
		var truncated bool
		if truncated, whole = truncatedAtEnd(ctx, tmp, tmp.size, whole); !truncated {
			break
		}
		typ, next, err := identify(ctx, r, size, end)
		if err != nil || typ != compression {
			break
		}
		offset = next
	}

	part := &Part{
		Offset:           start,
		Size:             end - start,
		Compression:      compression,
		UncompressedSize: tmp.size,
	}

	pos := int64(0)
	for {
		if err := context.Cause(ctx); err != nil {
			return nil, false, err
		}
		typ, off, err := identify(ctx, tmp, tmp.size, pos)
		if err != nil {
			return nil, false, fmt.Errorf("decompressed data: %w", err)
		}
		if typ == "" {
			return part, false, nil
		}
		if typ != "cpio" {
			return nil, false, fmt.Errorf("unexpected %s data at offset %d of the decompressed data", typ, off)
		}
		if opts.StopAtODC && isODC(tmp, off) {
			return part, true, nil
		}
		a, err := readArchive(ctx, tmp, tmp.size, off)
		if err != nil {
			return nil, false, fmt.Errorf("cpio archive at offset %d of the decompressed data: %w", off, err)
		}
		part.Archives = append(part.Archives, a)
		pos = off + a.Size
	}
}

// truncatedAtEnd returns whether the cpio archives (and zero padding) of r,
// which has the given size, from pos, where they are whole up to, end with
// a truncated archive, also one of only the start of its magic, and then
// where they are whole up to.
func truncatedAtEnd(ctx context.Context, r io.ReaderAt, size, pos int64) (bool, int64) {
	for {
		typ, off, err := identify(ctx, r, size, pos)
		if err != nil && size-off < int64(len(cpioMagic)) {
			start := make([]byte, size-off)
			if n, _ := r.ReadAt(start, off); n == len(start) && bytes.HasPrefix([]byte(cpioMagic), start) {
				return true, off
			}
		}
		if err != nil || typ != "cpio" {
			return false, pos
		}
		a, err := readArchive(ctx, r, size, off)
		if t, ok := errors.AsType[*cpio.TruncatedError](err); ok {
			return true, t.Whole
		}
		if err != nil {
			return false, pos
		}
		pos = off + a.Size
	}
}
