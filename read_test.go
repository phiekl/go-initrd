// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"pxy.se/go/compress/lzma"
	"pxy.se/go/compress/zstd"

	"pxy.se/go/initrd/cpio"
)

func TestRead(t *testing.T) {
	early := archive(t, "kernel/x86/microcode/GenuineIntel.bin", "ucode")
	main := gzipped(t, append(archive(t, "init", "#!/bin/sh"), archive(t, "etc/x", "y")...))
	i := mustRead(t, early, make([]byte, 100), main, make([]byte, 7), archive(t, "last", "z"))

	if len(i.Parts) != 3 {
		t.Fatalf("got %d parts", len(i.Parts))
	}
	p := i.Parts[1]
	if p.Compression != "gzip" || p.Offset != int64(len(early)+100) || p.Size != int64(len(main)) || len(p.Archives) != 2 {
		t.Errorf("got compressed part %+v", p)
	}
	want := []string{"kernel/x86/microcode/GenuineIntel.bin=ucode", "init=#!/bin/sh", "etc/x=y", "last=z"}
	if got := names(t, i); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestReadTemps checks that each compressed part is decompressed to a
// temporary of its own, here a file, made once the one before is written.
func TestReadTemps(t *testing.T) {
	data := bytes.Join([][]byte{
		gzipped(t, archive(t, "a", "x")), archive(t, "b", "y"), compressed(t, "zstd", archive(t, "c", "z")),
	}, nil)
	var temps []*os.File
	defer func() {
		for _, f := range temps {
			f.Close()
		}
	}()
	newTemp := func() (Temp, error) {
		f, err := os.CreateTemp(t.TempDir(), "")
		temps = append(temps, f)
		return f, err
	}
	i, err := Read(context.Background(), bytes.NewReader(data), int64(len(data)), newTemp)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, i); !slices.Equal(got, []string{"a=x", "b=y", "c=z"}) {
		t.Errorf("got %q", got)
	}
	if len(temps) != 2 {
		t.Fatalf("got %d temporaries, want 2", len(temps))
	}
	for n, f := range temps {
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if p := i.Parts[2*n]; fi.Size() != p.UncompressedSize {
			t.Errorf("temporary %d holds %d bytes, of a part of %d", n, fi.Size(), p.UncompressedSize)
		}
	}
}

func TestReadTempError(t *testing.T) {
	failed := errors.New("no temporary")
	data := gzipped(t, archive(t, "a", "x"))
	_, err := Read(context.Background(), bytes.NewReader(data), int64(len(data)), func() (Temp, error) { return nil, failed })
	if !errors.Is(err, failed) || !strings.Contains(err.Error(), "gzip data at offset 0") {
		t.Errorf("got %v", err)
	}
	// Uncompressed initrds don't use any.
	data = archive(t, "a", "x")
	if _, err := Read(context.Background(), bytes.NewReader(data), int64(len(data)), func() (Temp, error) { return nil, failed }); err != nil {
		t.Error(err)
	}
}

// TestReadCancelled checks that reading stops with the cause of the
// context once it is done, of compressed and uncompressed archives.
func TestReadCancelled(t *testing.T) {
	stop := errors.New("stopped")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(stop)
	for _, data := range [][]byte{gzipped(t, archive(t, "a", "x")), archive(t, "a", "x")} {
		if _, err := Read(ctx, bytes.NewReader(data), int64(len(data)), newMemTemp); !errors.Is(err, stop) {
			t.Errorf("got %v", err)
		}
	}
}

// TestReadSplitStream checks that an archive split over streams of one
// compression, here in entries, and over many, reads whole.
func TestReadSplitStream(t *testing.T) {
	arc := archive(t, "a", "aaaa", "b", "bbbb")
	var many [][]byte
	for chunk := range slices.Chunk(arc, 7) {
		many = append(many, gzipped(t, chunk))
	}
	for desc, data := range map[string][][]byte{
		"two":  {gzipped(t, arc[:100]), gzipped(t, arc[100:])},
		"many": many,
	} {
		// Of which the padding after the trailer is in parts of its own.
		i := mustRead(t, data...)
		if len(i.Parts[0].Archives) != 1 || len(i.Archives()) != 1 {
			t.Fatalf("%s: got %+v", desc, i.Parts)
		}
		if got := names(t, i); !slices.Equal(got, []string{"a=aaaa", "b=bbbb"}) {
			t.Errorf("%s: got %q", desc, got)
		}
	}
}

// TestReadSplitMagic checks that an archive split over streams in its
// magic, of which the first stream holds only the start, reads whole.
func TestReadSplitMagic(t *testing.T) {
	first, second := archive(t, "a", "x"), archive(t, "b", "y")
	for k := 1; k <= 6; k++ {
		i, err := read(gzipped(t, slices.Concat(first, second[:k])), gzipped(t, second[k:]))
		if err != nil {
			t.Errorf("%d bytes of the magic: %v", k, err)
			continue
		}
		if got := names(t, i); !slices.Equal(got, []string{"a=x", "b=y"}) {
			t.Errorf("%d bytes of the magic: got %q", k, got)
		}
	}
}

// cancelAt cancels the context once read from at offset at or beyond.
type cancelAt struct {
	io.ReaderAt
	at     int64
	cancel context.CancelCauseFunc
	cause  error
}

func (c cancelAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= c.at {
		c.cancel(c.cause)
	}
	return c.ReaderAt.ReadAt(p, off)
}

// TestReadCancelledInPadding checks that reading stops with the cause of
// the context once it is done while zero padding is skipped, not returning
// what was read.
func TestReadCancelledInPadding(t *testing.T) {
	arc := archive(t, "a", "x")
	data := slices.Concat(arc, make([]byte, 1<<20))
	stop := errors.New("stopped")
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	r := cancelAt{bytes.NewReader(data), int64(len(arc)), cancel, stop}
	if _, err := Read(ctx, r, int64(len(data)), newMemTemp); !errors.Is(err, stop) {
		t.Errorf("got %v", err)
	}
}

// countAfter cancels the context once read from at offset at or beyond,
// and counts the reads from then.
type countAfter struct {
	cancelAt
	reads *int
}

func (c countAfter) ReadAt(p []byte, off int64) (int, error) {
	if off >= c.at {
		*c.reads++
	}
	return c.cancelAt.ReadAt(p, off)
}

// TestReadCancelledInArchive checks that reading stops with the cause of
// the context once it is done in the zero padding between entries of an
// archive, at its next read, and that an archive read before still reads
// once the context is done.
func TestReadCancelledInArchive(t *testing.T) {
	first := archive(t, "a", "x")
	// Of the entry of "a" alone, before the trailer's header.
	entry := first[:bytes.Index(first[1:], []byte("070701"))+1]
	data := slices.Concat(entry, make([]byte, 1<<20), first)
	stop := errors.New("stopped")
	ctx, cancel := context.WithCancelCause(context.Background())
	reads := 0
	r := countAfter{cancelAt{bytes.NewReader(data), int64(len(entry)), cancel, stop}, &reads}
	if _, err := Read(ctx, r, int64(len(data)), newMemTemp); !errors.Is(err, stop) || reads > 2 {
		t.Errorf("got %v after %d reads", err, reads)
	}

	ctx, cancel = context.WithCancelCause(context.Background())
	i, err := Read(ctx, bytes.NewReader(first), int64(len(first)), newMemTemp)
	if err != nil {
		t.Fatal(err)
	}
	cancel(stop)
	if got := names(t, i); !slices.Equal(got, []string{"a=x"}) {
		t.Errorf("after canceling: got %q", got)
	}
}

func TestReadErrors(t *testing.T) {
	arc := archive(t, "a", "data")
	for desc, c := range map[string]struct {
		data  []byte
		check func(error) bool
	}{
		"truncated cpio": {arc[:50], func(err error) bool { return errors.Is(err, cpio.ErrTruncated) }},
		"truncated gzip": {gzipped(t, arc)[:30], func(err error) bool { return err != nil }},
		"garbage":        {[]byte("garbage"), func(err error) bool { return err != nil }},
		"truncated zstd": {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0}, func(err error) bool { return errors.Is(err, errTruncated) }},
		"truncated lzo":  {[]byte{0x89, 'L', 'Z', 'O', 0, 0}, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		// An archive split over streams must be continued by a stream of the
		// same compression, and end.
		"split continued by other compression": {
			append(gzipped(t, arc[:100]), compressed(t, "zstd", arc[100:])...), func(err error) bool { return err != nil },
		},
		"split with missing end": {gzipped(t, arc[:100]), func(err error) bool { return err != nil }},
	} {
		if _, err := read(c.data); !c.check(err) {
			t.Errorf("%s: got %v", desc, err)
		}
	}
}

// TestReadStopAtODC checks that with Options.StopAtODC, reading stops at
// an archive of the odc format, uncompressed or in a compressed part,
// keeping the archives before it, unread as what follows, and that Read
// reads past it.
func TestReadStopAtODC(t *testing.T) {
	odc := []byte(fmt.Sprintf("070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o%s\x00", 0, 1, 0o100644, 0, 0, 1, 0, 0, len(cpio.Trailer)+1, 0, cpio.Trailer))
	early, late := archive(t, "a", "x"), archive(t, "b", "y")
	// Of an entry "b" of "y", without a trailer, which the odc archive
	// follows as more entries would.
	open := []byte(fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08Xb\x00y\x00\x00\x00", 1, 0o100644, 0, 0, 1, 0, 1, 0, 0, 0, 0, 2, 0))
	for desc, data := range map[string][]byte{
		"uncompressed":           slices.Concat(early, odc, []byte("junk")),
		"compressed":             slices.Concat(early, gzipped(t, slices.Concat(late, odc, []byte("junk")))),
		"after no trailer":       slices.Concat(early, open, odc, []byte("junk")),
		"compressed, no trailer": slices.Concat(early, gzipped(t, slices.Concat(open, odc, []byte("junk")))),
	} {
		i, err := ReadWith(context.Background(), bytes.NewReader(data), int64(len(data)), newMemTemp, Options{StopAtODC: true})
		if err != nil {
			t.Fatalf("%s: %v", desc, err)
		}
		want := []string{"a=x"}
		if desc != "uncompressed" {
			want = append(want, "b=y")
		}
		if got := names(t, i); !i.StoppedAtODC || !slices.Equal(got, want) {
			t.Errorf("%s: stopped %v, got %q", desc, i.StoppedAtODC, got)
		}
		if _, err := read(data); err == nil {
			t.Errorf("%s: read past the odc archive without an error", desc)
		}
	}
	if i := mustRead(t, early, odc, late); i.StoppedAtODC || len(i.Archives()) != 3 {
		t.Errorf("without the option: stopped %v, %d archives", i.StoppedAtODC, len(i.Archives()))
	}
}

func TestReadEmpty(t *testing.T) {
	if i := mustRead(t, make([]byte, 1000)); len(i.Parts) != 0 {
		t.Errorf("got %+v", i.Parts)
	}
}

// unpadded returns a newc archive of a file, padded only to 4 bytes, as
// written by the kernel's gen_init_cpio.
func unpadded(name, data string) []byte {
	var b bytes.Buffer
	for _, e := range []struct{ name, data string }{{name, data}, {cpio.Trailer, ""}} {
		fmt.Fprintf(&b, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%s\x00",
			1, 0o100644, 0, 0, 1, 0, len(e.data), 0, 0, 0, 0, len(e.name)+1, 0, e.name)
		b.Write(make([]byte, (4-b.Len()%4)%4))
		b.WriteString(e.data)
		b.Write(make([]byte, (4-b.Len()%4)%4))
	}
	return b.Bytes()
}

func TestReadUnpaddedArchives(t *testing.T) {
	// Followed by more zeros than are read at once while skipping them.
	i := mustRead(t, unpadded("a", "hello\n"), unpadded("b", "x"), gzipped(t, archive(t, "c", "y")), make([]byte, 70000))
	if got := names(t, i); !slices.Equal(got, []string{"a=hello\n", "b=x", "c=y"}) {
		t.Errorf("got %q", got)
	}
}

// TestReadLZ4Frame checks that lz4 data of the frame format, which Linux
// doesn't unpack, is told to be such, also after an archive.
func TestReadLZ4Frame(t *testing.T) {
	frame := []byte{0x04, 0x22, 0x4d, 0x18, 0x64, 0x40, 0xa7}
	archive := rawArchive(t, fullEntry{cpio.Entry{Name: "f", Mode: 0o100644}, ""})
	for _, data := range [][]byte{frame, append(archive, frame...)} {
		_, err := read(data)
		want := fmt.Sprintf("lz4 frame format at offset %d", len(data)-len(frame))
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "lz4 -l") {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

// TestReadRAMDisk checks that filesystem images, which Linux mounts as RAM
// disks, compressed or not, are told to be such.
func TestReadRAMDisk(t *testing.T) {
	image := func(offset int, magic ...byte) []byte {
		b := make([]byte, 4096)
		b[0] = 1 // Not zero padding.
		copy(b[offset:], magic)
		return b
	}
	for fs, data := range map[string][]byte{
		"ext2":   image(1024+56, 0x53, 0xef),
		"minix":  image(1024+16, 0x8f, 0x13),
		"cramfs": image(512, 0x45, 0x3d, 0xcd, 0x28),
		// Not padded.
		"cramfs at 0": image(0, 0x45, 0x3d, 0xcd, 0x28),
		"squashfs":    image(0, 'h', 's', 'q', 's'),
		"romfs":       image(0, []byte("-rom1fs-")...),
	} {
		for _, compressed := range []bool{false, true} {
			if compressed {
				data = gzipped(t, data)
			}
			_, err := read(data)
			if !errors.Is(err, ErrRAMDisk) || !strings.Contains(err.Error(), strings.Fields(fs)[0]+" filesystem") {
				t.Errorf("%s (compressed %v): got %v", fs, compressed, err)
			}
		}
	}
	// Elsewhere than at the start, it's not one.
	if _, err := read(rawArchive(t, fullEntry{cpio.Entry{Name: "f", Mode: 0o100644}, ""}), image(1024+56, 0x53, 0xef)); errors.Is(err, ErrRAMDisk) {
		t.Errorf("after an archive: got %v", err)
	}
}

// TestReadMaxWindow checks that with Options.MaxWindow, a stream of lzma,
// xz or zstd declaring a larger dictionary, or window, of 8 MiB as each
// writes by default, fails, and that one within it, or of no limit, is
// read.
func TestReadMaxWindow(t *testing.T) {
	// Of more than a block of zstd's, which else writes a frame of a
	// single segment, whose window is its size.
	arc := archive(t, "a", strings.Repeat("x", 300<<10))
	for _, compression := range []string{"lzma", "xz", "zstd"} {
		data := compressed(t, compression, arc)
		for _, maxWindow := range []int64{1 << 20, 8 << 20, math.MaxInt64} {
			_, err := ReadWith(context.Background(), bytes.NewReader(data), int64(len(data)), newMemTemp, Options{MaxWindow: maxWindow})
			_, dictErr := errors.AsType[*lzma.ErrDictSize](err)
			limited := dictErr || errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrDecoderSizeExceeded)
			if want := maxWindow < 8<<20; limited != want || (!want && err != nil) {
				t.Errorf("%s, limit %d: got %v", compression, maxWindow, err)
			}
			z, err := NewReaderWith(bytes.NewReader(data), compression, Options{MaxWindow: maxWindow})
			if err == nil {
				_, err = io.ReadAll(z)
			}
			if (err == nil) != (maxWindow >= 8<<20) {
				t.Errorf("%s, limit %d, NewReaderWith: got %v", compression, maxWindow, err)
			}
		}
	}
}

// TestReadZstdBlockTooLarge checks that a damaged zstd frame with a block
// larger than its window, or than the 128 KiB of any block, doesn't fail
// with the errors that Options.MaxWindow documents, and that a frame with a
// window over the limit does, also after a skippable frame.
func TestReadZstdBlockTooLarge(t *testing.T) {
	// A frame of a raw block of 2 KiB, or of an RLE block of 129 KiB, in the
	// window that the descriptor declares.
	raw := func(descriptor byte) []byte {
		return append([]byte{0x28, 0xb5, 0x2f, 0xfd, 0, descriptor, 0x01, 0x40, 0}, make([]byte, 2<<10)...)
	}
	rle := func(descriptor byte) []byte {
		return []byte{0x28, 0xb5, 0x2f, 0xfd, 0, descriptor, 0x03, 0x20, 0x10, 0}
	}
	skippable := []byte{0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 'x', 'y', 'z'}
	for _, c := range []struct {
		name      string
		data      []byte
		maxWindow int64
		limited   bool
	}{
		{"window of 1 KiB, of no limit", raw(0), 0, false},
		{"window of 1 KiB, of a limit of 1 KiB", raw(0), 1 << 10, false},
		{"window of 1 KiB, of a limit of 1 MiB", raw(0), 1 << 20, false},
		{"window of 2 MiB, of a limit of 1 MiB", raw(11 << 3), 1 << 20, true},
		{"window of 1 GiB, of no limit", raw(20 << 3), 0, true},
		{"block of 129 KiB, of a limit of 1 MiB", rle(10 << 3), 1 << 20, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			check := func(what string, err error) {
				t.Helper()
				limited := errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrDecoderSizeExceeded)
				if limited != c.limited || errors.Is(err, errZstdBlock) == c.limited {
					t.Errorf("%s: got %v", what, err)
				}
			}
			opts := Options{MaxWindow: c.maxWindow}
			_, err := ReadWith(context.Background(), bytes.NewReader(c.data), int64(len(c.data)), newMemTemp, opts)
			check("ReadWith", err)
			for _, data := range [][]byte{c.data, slices.Concat(skippable, skippable, c.data)} {
				z, err := NewReaderWith(bytes.NewReader(data), "zstd", opts)
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.ReadAll(z)
				check("NewReaderWith", err)
				if err := z.Close(); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// TestNewReaderZstdShort checks that a zstd frame shorter than the longest
// header is read without waiting for what follows it, as in a pipe, where an
// error follows here, and that nothing is read before the first Read, or by
// one of no bytes.
func TestNewReaderZstdShort(t *testing.T) {
	stop := errors.New("read past the frame")
	// A raw block of one byte.
	frame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x09, 0, 0, 'a'}
	skippable := []byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}
	for _, data := range [][]byte{frame, slices.Concat(skippable, frame)} {
		read := false
		start := readerFunc(func([]byte) (int, error) {
			read = true
			return 0, io.EOF
		})
		z, err := NewReader(io.MultiReader(start, bytes.NewReader(data), iotest.ErrReader(stop)), "zstd")
		if err != nil {
			t.Fatal(err)
		}
		if n, err := z.Read(nil); n != 0 || err != nil {
			t.Errorf("reading no bytes: got %d, %v", n, err)
		}
		if read {
			t.Error("NewReader, or reading no bytes, reads")
		}
		if got, err := io.ReadAll(z); err != nil || string(got) != "a" {
			t.Errorf("got %q, %v", got, err)
		}
		if err := z.Close(); err != nil {
			t.Error(err)
		}
	}
}

// readerFunc is a reader of what the function gives.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
