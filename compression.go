// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"

	"pxy.se/go/initrd/lzo"
)

// A codec decompresses one compression format.
type codec struct {
	// newReader decodes one stream. Unless end is set, it must not consume
	// bytes after that stream.
	newReader func(r *bufio.Reader) (io.ReadCloser, error)
	// end bounds readers that read ahead. It returns the end offset of the
	// stream starting at offset in r, whose total size is size.
	end func(r io.ReaderAt, size, offset int64) (int64, error)
}

// codecs are the supported compressions: all those Linux supports.
var codecs = map[string]codec{
	"bzip2": {
		newReader: func(r *bufio.Reader) (io.ReadCloser, error) {
			src := &bzip2Source{r: r}
			return &bzip2Reader{bzip2.NewReader(src), src}, nil
		},
	},
	"gzip": {
		newReader: func(r *bufio.Reader) (io.ReadCloser, error) {
			zr, err := gzip.NewReader(r)
			if err != nil {
				return nil, err
			}
			// Stop after one member, as Linux does.
			zr.Multistream(false)
			return zr, nil
		},
	},
	"lz4": {
		newReader: func(r *bufio.Reader) (io.ReadCloser, error) {
			return io.NopCloser(lz4.NewReader(r)), nil
		},
		end: lz4LegacyEnd,
	},
	"lzo": {
		newReader: func(r *bufio.Reader) (io.ReadCloser, error) {
			zr, err := lzo.NewReader(r)
			if err != nil {
				return nil, err
			}
			return io.NopCloser(zr), nil
		},
	},
	"lzma": {
		newReader: func(r *bufio.Reader) (io.ReadCloser, error) {
			zr, err := lzma.NewReader(r)
			if err != nil {
				return nil, err
			}
			return io.NopCloser(zr), nil
		},
	},
	"xz": {
		newReader: func(r *bufio.Reader) (io.ReadCloser, error) {
			zr, err := xz.ReaderConfig{SingleStream: true}.NewReader(r)
			if err != nil {
				return nil, err
			}
			return &xzReader{zr, r}, nil
		},
	},
	"zstd": {
		newReader: func(r *bufio.Reader) (io.ReadCloser, error) {
			zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
			if err != nil {
				return nil, err
			}
			return zr.IOReadCloser(), nil
		},
		end: zstdFrameEnd,
	},
}

// magics are the magic numbers of the compressions Linux supports, as checked
// by Linux (lib/decompress.c), with bzip2's "BZh" followed by the block size.
var magics = []struct {
	magic []byte
	name  string
}{
	{[]byte{0x1f, 0x8b}, "gzip"},
	{[]byte{0x1f, 0x9e}, "gzip"},
	{[]byte("BZh"), "bzip2"},
	{[]byte{0x5d, 0x00, 0x00}, "lzma"},
	{[]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, "xz"},
	{[]byte{0x89, 'L', 'Z', 'O'}, "lzo"},
	{[]byte{0x02, 0x21, 0x4c, 0x18}, "lz4"},
	{[]byte{0x28, 0xb5, 0x2f, 0xfd}, "zstd"},
}

// Compressions returns the names of the supported compressions, sorted: all
// those Linux supports.
func Compressions() []string {
	return slices.Sorted(maps.Keys(codecs))
}

// UnsupportedError is returned for a compression of a name that isn't one
// of Compressions.
type UnsupportedError struct {
	Compression string
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("%s compression is not supported", e.Compression)
}

func getCodec(name string) (codec, error) {
	c, ok := codecs[name]
	if !ok {
		return codec{}, &UnsupportedError{name}
	}
	return c, nil
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// contextReader reads r until ctx is done, and then fails with its cause.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := context.Cause(r.ctx); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// NewReader returns a reader of the stream of the given compression (one of
// Compressions) r starts with, decompressed, as to tell what's in it by its
// start: unlike Decompress, it doesn't find where the stream ends, and may
// read beyond it.
func NewReader(r io.Reader, compression string) (io.ReadCloser, error) {
	c, err := getCodec(compression)
	if err != nil {
		return nil, err
	}
	return c.newReader(bufio.NewReader(r))
}

// Decompress decompresses the single stream of the given compression (one
// of Compressions) at the given offset of r, which has the given size,
// writing the data to w. It returns the offset of the end of the stream,
// where what follows it in an initrd starts. It stops with the cause of
// ctx once ctx is done.
func Decompress(ctx context.Context, r io.ReaderAt, size, offset int64, compression string, w io.Writer) (int64, error) {
	c, err := getCodec(compression)
	if err != nil {
		return 0, err
	}

	end := int64(-1)
	if c.end != nil {
		if end, err = c.end(r, size, offset); err != nil {
			return 0, err
		}
		size = end
	}

	// A buffered reader (an io.ByteReader) makes decompressors read no more
	// than the stream, so the bytes consumed are those read from the source
	// minus those still buffered.
	cr := &countingReader{r: io.NewSectionReader(r, offset, size-offset)}
	br := bufio.NewReader(cr)
	zr, err := c.newReader(br)
	if err != nil {
		return 0, err
	}
	defer func() { _ = zr.Close() }()
	if _, err := io.Copy(w, contextReader{ctx, zr}); err != nil {
		return 0, err
	}
	if end < 0 {
		end = offset + cr.n - int64(br.Buffered())
	}
	return end, nil
}

// xzReader reads a single xz stream. The xz reader reads exactly the stream,
// except for a byte to check that no data follows, which xzReader unreads.
type xzReader struct {
	*xz.Reader
	src *bufio.Reader
}

func (r *xzReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	// The error isn't exported.
	if err != nil && err.Error() == "xz: unexpected data after stream" {
		if err := r.src.UnreadByte(); err != nil {
			return n, err
		}
		return n, io.EOF
	}
	return n, err
}

func (r *xzReader) Close() error { return nil }

// bzip2Reader reads a single bzip2 stream with the standard library's reader,
// which reads exactly the stream, except that it continues with any following
// stream, and fails on any other following data after reading two bytes of
// it. With bzip2Source, it stops at a following stream, and the two bytes are
// unread.
type bzip2Reader struct {
	io.Reader
	src *bzip2Source
}

var errBzip2Following = bzip2.StructuralError("bad magic value in continuation file")

func (r *bzip2Reader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == errBzip2Following {
		r.src.held -= 2
		err = io.EOF
	}
	if err == io.EOF {
		_, err := r.src.r.Discard(r.src.held)
		r.src.held = 0
		if err != nil {
			return n, err
		}
	}
	return n, err
}

func (r *bzip2Reader) Close() error { return nil }

// bzip2Source is the source of a bzip2Reader. It holds back the last two
// bytes read in the buffer (so that they can be unread), and ends before the
// start of a bzip2 stream (its header and the magic number of a block or of
// the end of the stream) not at the start of the source.
type bzip2Source struct {
	r    *bufio.Reader
	held int // the number of bytes read, but not discarded from r
	read bool
}

// bzip2Start reports whether p starts with the start of a bzip2 stream.
func bzip2Start(p []byte) bool {
	if len(p) < 10 || !bytes.HasPrefix(p, []byte("BZh")) || p[3] < '1' || p[3] > '9' {
		return false
	}
	magic := string(p[4:10])
	return magic == "1AY&SY" || magic == "\x17rE8P\x90"
}

func (s *bzip2Source) ReadByte() (byte, error) {
	p, err := s.r.Peek(s.held + 10)
	if len(p) <= s.held {
		return 0, err
	}
	if s.read && bzip2Start(p[s.held:]) {
		return 0, io.EOF
	}
	b := p[s.held]
	s.read = true
	if s.held++; s.held > 2 {
		s.r.Discard(1)
		s.held--
	}
	return b, nil
}

// Read is only there for the io.Reader interface: as an io.ByteReader,
// bzip2Source is only read by ReadByte.
func (s *bzip2Source) Read(p []byte) (int, error) {
	for i := range p {
		b, err := s.ReadByte()
		if err != nil {
			return i, err
		}
		p[i] = b
	}
	return len(p), nil
}

// errTruncated is returned for streams cut short by the end of the file.
var errTruncated = errors.New("unexpected end of file")

// lz4LegacyMagic is the magic number of the lz4 legacy format.
const lz4LegacyMagic = 0x184c2102

// lz4FrameMagic is the magic number of the lz4 frame format, the lz4
// command's default, which Linux doesn't unpack.
const lz4FrameMagic = 0x184d2204

// lz4LegacyEnd returns the offset of the end of the lz4 legacy format stream
// at the given offset of r, which has the given size. As the format has no
// end marker, the stream continues (as in Linux) until the end of the file,
// or until zero padding.
func lz4LegacyEnd(r io.ReaderAt, size, offset int64) (int64, error) {
	header := make([]byte, 4)
	for offset < size {
		n, err := r.ReadAt(header, offset)
		if err != nil && err != io.EOF {
			return 0, err
		}
		if !slices.ContainsFunc(header[:n], func(b byte) bool { return b != 0 }) {
			break
		}
		if n != 4 {
			return 0, errTruncated
		}
		// The magic number may be repeated within the stream.
		if value := binary.LittleEndian.Uint32(header); value == lz4LegacyMagic {
			offset += 4
		} else {
			offset += 4 + int64(value)
		}
	}
	if offset > size {
		return 0, errTruncated
	}
	return offset, nil
}

// zstdFrameEnd returns the offset of the end of the zstd frame at the given
// offset of r, which has the given size, by parsing the frame and block
// headers (see RFC 8878).
func zstdFrameEnd(r io.ReaderAt, size, offset int64) (int64, error) {
	read := func(n int) ([]byte, error) {
		b := make([]byte, n)
		if _, err := r.ReadAt(b, offset); err != nil {
			if err == io.EOF {
				err = errTruncated
			}
			return nil, err
		}
		offset += int64(n)
		return b, nil
	}

	// The magic number and the frame header descriptor.
	b, err := read(5)
	if err != nil {
		return 0, err
	}
	descriptor := b[4]
	singleSegment := int(descriptor >> 5 & 1)
	checksum := int64(descriptor >> 2 & 1)
	// Skip the window descriptor, dictionary id and frame content size.
	offset += int64(1 - singleSegment + []int{0, 1, 2, 4}[descriptor&3] + []int{singleSegment, 2, 4, 8}[descriptor>>6])

	for {
		b, err := read(3)
		if err != nil {
			return 0, err
		}
		header := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
		switch header >> 1 & 3 {
		case 1:
			// RLE blocks contain a single byte.
			offset++
		case 3:
			return 0, fmt.Errorf("reserved zstd block type at offset %d", offset-3)
		default:
			offset += int64(header >> 3)
		}
		if header&1 != 0 {
			break
		}
	}
	offset += 4 * checksum
	if offset > size {
		return 0, errTruncated
	}
	return offset, nil
}

// Identify identifies the data at the given offset of r, which has the given
// size, after skipping any zero padding (which Linux allows between parts).
// It returns "cpio" or the name of a compression, or "" at the end, and the
// offset of the data.
func Identify(r io.ReaderAt, size, offset int64) (string, int64, error) {
	return identify(context.Background(), r, size, offset)
}

// identify is Identify, stopping with the cause of ctx once ctx is done, as
// the zero padding may be long.
func identify(ctx context.Context, r io.ReaderAt, size, offset int64) (string, int64, error) {
	start := offset
	buf := make([]byte, 64*1024)
	for offset < size {
		if err := context.Cause(ctx); err != nil {
			return "", offset, err
		}
		n, err := r.ReadAt(buf, offset)
		if n == 0 && err != nil {
			return "", offset, err
		}
		skipped := len(buf[:n]) - len(bytes.TrimLeft(buf[:n], "\x00"))
		offset += int64(skipped)
		if skipped < n {
			break
		}
	}
	if offset >= size {
		return "", offset, nil
	}

	magic := make([]byte, 6)
	n, _ := r.ReadAt(magic, offset)
	magic = magic[:n]
	if bytes.HasPrefix(magic, []byte("07070")) {
		return "cpio", offset, nil
	}
	for _, m := range magics {
		if bytes.HasPrefix(magic, m.magic) {
			return m.name, offset, nil
		}
	}
	if len(magic) >= 4 && binary.LittleEndian.Uint32(magic) == lz4FrameMagic {
		return "", offset, fmt.Errorf("lz4 frame format at offset %d, which Linux doesn't unpack: initrds need the legacy format (lz4 -l)", offset)
	}
	if start == 0 {
		if fs := ramDiskImage(r); fs != "" {
			return "", start, fmt.Errorf("%w, an image of a %s filesystem, which Linux mounts (with CONFIG_BLK_DEV_RAM) instead of unpacking it as an initramfs of cpio archives", ErrRAMDisk, fs)
		}
	}
	return "", offset, fmt.Errorf("unknown magic %x at offset %d", magic, offset)
}

// ErrRAMDisk is the error of initrds that are filesystem images (see
// ramDiskImage), not cpio archives.
var ErrRAMDisk = errors.New("an old-style initrd (RAM disk)")

// ramDiskImage returns the filesystem of the image at the start of r, if it's
// one Linux loads as a RAM disk (identify_ramdisk_image(), when unpacking it
// as an initramfs fails), or else "".
func ramDiskImage(r io.ReaderAt) string {
	b := make([]byte, 1024+512)
	n, _ := r.ReadAt(b, 0)
	b = b[:n]
	// The fields at the offsets, or 0 beyond the data.
	u16 := func(offset int) uint16 {
		if offset+2 > len(b) {
			return 0
		}
		return binary.LittleEndian.Uint16(b[offset:])
	}
	u32 := func(offset int) uint32 {
		if offset+4 > len(b) {
			return 0
		}
		return binary.LittleEndian.Uint32(b[offset:])
	}
	// The magics and offsets of identify_ramdisk_image() (of the image at
	// block 0, and 1 of 1024 bytes): ROMSB_WORD0 and 1 (romfs_fs.h),
	// CRAMFS_MAGIC and SQUASHFS_MAGIC (magic.h), the s_magic of struct
	// minix_super_block (minix_fs.h), and EXT2_SB_MAGIC_OFFSET (ext2_fs.h).
	const cramfsMagic = 0x28cd3d45
	switch {
	case bytes.HasPrefix(b, []byte("-rom1fs-")):
		return "romfs"
	// Also padded to 512 bytes.
	case u32(0) == cramfsMagic, u32(512) == cramfsMagic:
		return "cramfs"
	case bytes.HasPrefix(b, []byte("hsqs")):
		return "squashfs"
	case u16(1024+16) == 0x137f, u16(1024+16) == 0x138f:
		return "minix"
	case u16(1024+56) == 0xef53:
		return "ext2"
	}
	return ""
}
