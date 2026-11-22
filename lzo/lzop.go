// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package lzo reads and writes lzop format data (as written by the lzop
// command), with LZO1X compressed blocks, which is the lzo compression Linux
// supports for initrds (lib/decompress_unlzo.c).
package lzo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"io"
)

// Magic is the magic number of lzop data.
var Magic = []byte{0x89, 'L', 'Z', 'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a}

// Header flags.
const (
	flagAdler32D   = 0x1    // an adler32 checksum of each block's data
	flagAdler32C   = 0x2    // an adler32 checksum of each block's compressed data
	flagStdin      = 0x4    // compressed from stdin
	flagStdout     = 0x8    // compressed to stdout
	flagExtraField = 0x40   // an extra header field
	flagCRC32D     = 0x100  // a crc32 checksum of each block's data
	flagCRC32C     = 0x200  // a crc32 checksum of each block's compressed data
	flagFilter     = 0x800  // a filter was applied to the data
	flagHeaderCRC  = 0x1000 // the header checksum is a crc32, not adler32
	flagOSUnix     = 0x03000000
)

const (
	// version is the lzop version written, of lzop 1.04.
	version = 0x1040
	// libVersion is the LZO library version written, of LZO 2.10.
	libVersion = 0x20a0
	// versionNeeded is the lzop version needed to extract the data.
	versionNeeded = 0x0940
	// methodLZO1X1 is the compression method written (lzop -3's), level is
	// the level lzop writes with it.
	methodLZO1X1 = 1
	level        = 5
	// blockSize is the size of the blocks written (lzop's default, and the
	// maximum Linux supports).
	blockSize = 256 * 1024
	// maxBlockSize is the maximum size of a block read (lzop's maximum).
	maxBlockSize = 64 * 1024 * 1024
)

// ErrFormat is returned for invalid lzop data.
var ErrFormat = errors.New("lzo: invalid lzop data")

func formatError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrFormat}, args...)...)
}

// Reader decompresses lzop data. As it reads no more than the data, the end of
// the data is known from what was read from the underlying reader.
type Reader struct {
	r     io.Reader
	flags uint32
	block []byte // the data of the current block
	pos   int    // the position in block
	buf   []byte // the compressed data of the current block
	err   error
}

// NewReader returns a reader of the lzop data read from r, after reading its
// header.
func NewReader(r io.Reader) (*Reader, error) {
	z := &Reader{r: r}
	if err := z.readHeader(); err != nil {
		return nil, unexpectedEOF(err)
	}
	return z, nil
}

func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (z *Reader) readHeader() error {
	magic := make([]byte, len(Magic))
	if _, err := io.ReadFull(z.r, magic); err != nil {
		return err
	}
	if !bytes.Equal(magic, Magic) {
		return formatError("bad magic number")
	}

	// The header is checksummed, from after the magic number to the checksum.
	var header bytes.Buffer
	read := func(n int) ([]byte, error) {
		b := make([]byte, n)
		if _, err := io.ReadFull(z.r, b); err != nil {
			return nil, err
		}
		header.Write(b)
		return b, nil
	}
	b, err := read(4)
	if err != nil {
		return err
	}
	version := binary.BigEndian.Uint16(b)
	if version < 0x0900 {
		return formatError("unsupported version %#x", version)
	}
	newer := version >= 0x0940
	// The library version, the version needed to extract, the method and the
	// level.
	n := 1
	if newer {
		n += 3
	}
	if b, err = read(n); err != nil {
		return err
	}
	if newer && binary.BigEndian.Uint16(b) > version {
		return formatError("version %#x needed", binary.BigEndian.Uint16(b))
	}
	// The methods of LZO1X, which Linux supports.
	if method := b[n-1-btoi(newer)]; method < 1 || method > 3 {
		return formatError("unsupported method %d", method)
	}

	if b, err = read(4); err != nil {
		return err
	}
	z.flags = binary.BigEndian.Uint32(b)
	if z.flags&flagFilter != 0 {
		// Not supported by Linux.
		return formatError("filters are not supported")
	}
	// The mode, the mtime, and the high bits of the mtime.
	n = 8
	if newer {
		n += 4
	}
	if _, err := read(n); err != nil {
		return err
	}
	// The name.
	if b, err = read(1); err != nil {
		return err
	}
	if _, err := read(int(b[0])); err != nil {
		return err
	}

	var sum hash.Hash32 = adler32.New()
	if z.flags&flagHeaderCRC != 0 {
		sum = crc32.NewIEEE()
	}
	sum.Write(header.Bytes())
	if err := z.readChecksum(sum.Sum32(), "header"); err != nil {
		return err
	}

	if z.flags&flagExtraField != 0 {
		// The extra field, its size and its checksum.
		b := make([]byte, 4)
		if _, err := io.ReadFull(z.r, b); err != nil {
			return err
		}
		size := binary.BigEndian.Uint32(b)
		if _, err := io.CopyN(io.Discard, z.r, int64(size)+4); err != nil {
			return err
		}
	}
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// readChecksum reads a checksum, and compares it with want.
func (z *Reader) readChecksum(want uint32, what string) error {
	b := make([]byte, 4)
	if _, err := io.ReadFull(z.r, b); err != nil {
		return err
	}
	if got := binary.BigEndian.Uint32(b); got != want {
		return formatError("bad %s checksum", what)
	}
	return nil
}

// checksums returns the checksum functions of the given adler32 and crc32
// flags that are set in flags, in the order of the checksums in the data.
func checksums(flags, adler32Flag, crc32Flag uint32) []func([]byte) uint32 {
	var funcs []func([]byte) uint32
	if flags&adler32Flag != 0 {
		funcs = append(funcs, adler32.Checksum)
	}
	if flags&crc32Flag != 0 {
		funcs = append(funcs, crc32.ChecksumIEEE)
	}
	return funcs
}

// verify reports whether the checksums of data are those in sums.
func verify(funcs []func([]byte) uint32, sums, data []byte) bool {
	for i, f := range funcs {
		if f(data) != binary.BigEndian.Uint32(sums[4*i:]) {
			return false
		}
	}
	return true
}

func (z *Reader) Read(p []byte) (int, error) {
	for z.pos == len(z.block) {
		if z.err != nil {
			return 0, z.err
		}
		if z.err = z.readBlock(); z.err != nil {
			z.block = z.block[:0]
		}
	}
	n := copy(p, z.block[z.pos:])
	z.pos += n
	return n, nil
}

// readBlock reads the next block.
func (z *Reader) readBlock() error {
	z.block, z.pos = z.block[:0], 0
	// Any end of the data before the end marker is unexpected.
	readFull := func(b []byte) error {
		_, err := io.ReadFull(z.r, b)
		return unexpectedEOF(err)
	}
	b := make([]byte, 8)
	if err := readFull(b[:4]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(b)
	if size == 0 {
		return io.EOF
	}
	if size > maxBlockSize {
		return formatError("block size %d too large", size)
	}
	if err := readFull(b[4:]); err != nil {
		return err
	}
	compressedSize := binary.BigEndian.Uint32(b[4:])
	if compressedSize == 0 || compressedSize > size {
		return formatError("bad compressed block size %d", compressedSize)
	}
	stored := compressedSize == size

	// The checksums are written before the data: those of the data, and
	// those of the compressed data (only for compressed blocks).
	dataSums := checksums(z.flags, flagAdler32D, flagCRC32D)
	var compressedSums []func([]byte) uint32
	if !stored {
		compressedSums = checksums(z.flags, flagAdler32C, flagCRC32C)
	}
	sums := make([]byte, 4*(len(dataSums)+len(compressedSums)))
	if err := readFull(sums); err != nil {
		return err
	}

	if cap(z.buf) < int(compressedSize) {
		z.buf = make([]byte, compressedSize)
	}
	z.buf = z.buf[:compressedSize]
	if err := readFull(z.buf); err != nil {
		return err
	}
	if !verify(compressedSums, sums[4*len(dataSums):], z.buf) {
		return formatError("bad compressed data checksum")
	}

	if cap(z.block) < int(size) {
		z.block = make([]byte, size)
	}
	z.block = z.block[:size]
	if stored {
		copy(z.block, z.buf)
	} else {
		// Linux requires the data to be exactly the block.
		n, consumed, err := decompress1x(z.block, z.buf)
		if err != nil {
			return formatError("%v", err)
		}
		if n != int(size) || consumed != int(compressedSize) {
			return formatError("block of %d bytes decompressed to %d bytes from %d bytes", size, n, consumed)
		}
	}
	if !verify(dataSums, sums, z.block) {
		return formatError("bad data checksum")
	}
	return nil
}

// Writer compresses data in the lzop format, like lzop -3 does (except that
// the mtime is 0, for reproducibility): in blocks of 256 KiB compressed with
// LZO1X-1, with an adler32 checksum of their data.
type Writer struct {
	w       io.Writer
	buf     []byte
	written bool // whether the header has been written
	err     error
}

// NewWriter returns a writer compressing data to w. Close must be called to
// write the end of the data.
func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w, buf: make([]byte, 0, blockSize)}
}

func (z *Writer) writeHeader() error {
	h := binary.BigEndian.AppendUint16(nil, version)
	h = binary.BigEndian.AppendUint16(h, libVersion)
	h = binary.BigEndian.AppendUint16(h, versionNeeded)
	h = append(h, methodLZO1X1, level)
	h = binary.BigEndian.AppendUint32(h, flagOSUnix|flagStdout|flagStdin|flagAdler32D)
	// The mode, mtime (and its high bits) and the (empty) name.
	h = append(h, make([]byte, 4+4+4+1)...)
	h = binary.BigEndian.AppendUint32(h, adler32.Checksum(h))
	_, err := z.w.Write(append(bytes.Clone(Magic), h...))
	return err
}

func (z *Writer) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		if z.err != nil {
			return n, z.err
		}
		k := min(len(p), blockSize-len(z.buf))
		z.buf = append(z.buf, p[:k]...)
		p = p[k:]
		n += k
		if len(z.buf) == blockSize {
			z.err = z.writeBlock()
		}
	}
	return n, z.err
}

func (z *Writer) writeBlock() error {
	if !z.written {
		if err := z.writeHeader(); err != nil {
			return err
		}
		z.written = true
	}
	if len(z.buf) == 0 {
		return nil
	}
	data := compress1x(z.buf)
	if len(data) >= len(z.buf) {
		// Incompressible blocks are stored.
		data = z.buf
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(len(z.buf)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
	b = binary.BigEndian.AppendUint32(b, adler32.Checksum(z.buf))
	if _, err := z.w.Write(append(b, data...)); err != nil {
		return err
	}
	z.buf = z.buf[:0]
	return nil
}

// Close writes any pending data and the end of the data. It doesn't close the
// underlying writer.
func (z *Writer) Close() error {
	if z.err != nil {
		return z.err
	}
	if z.err = z.writeBlock(); z.err != nil {
		return z.err
	}
	_, z.err = z.w.Write([]byte{0, 0, 0, 0})
	if z.err == nil {
		z.err = errors.New("lzo: writer closed")
		return nil
	}
	return z.err
}
