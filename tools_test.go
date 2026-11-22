// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The tests of initrds made by the real tools (GNU cpio and the
// compressors), as dracut and initramfs-tools make them. They're skipped if
// a tool isn't installed (see testtools).

// file is the path and contents of an entry.
type file struct {
	path string
	data []byte
}

// files returns the entries of the initrd's archives with paths starting
// with prefix.
func files(t *testing.T, i *Initrd, prefix string) []file {
	t.Helper()
	var got []file
	for _, a := range i.Archives() {
		for _, e := range a.Entries {
			if !strings.HasPrefix(e.Path(), prefix) {
				continue
			}
			// Of the crc format, the checksums are checked.
			data, err := io.ReadAll(a.CheckedData(&e))
			if err != nil {
				t.Fatalf("%s: %v", e.Name, err)
			}
			got = append(got, file{e.Path(), data})
		}
	}
	return got
}

// TestReadGNUCpioFormats reads the archives of every format GNU cpio writes,
// followed by a compressed archive.
func TestReadGNUCpioFormats(t *testing.T) {
	src := randomFiles(t, 3, 100)
	for _, format := range []string{"odc", "crc", "newc"} {
		t.Run(format, func(t *testing.T) {
			arc := run(t, src, nil, "find . | cpio -o --quiet -H "+format)
			i := mustRead(t, arc, run(t, src, arc, "gzip"))
			if n := len(files(t, i, "r")); n != 6 {
				t.Errorf("got %d files, want 6", n)
			}
		})
	}
}

// TestReadSplitStreamsOfTools reads an archive split over several streams
// compressed by the real compressors, as parallel compressors write them.
func TestReadSplitStreamsOfTools(t *testing.T) {
	src := randomFiles(t, 20, 5000)
	arc := run(t, src, nil, "find . | cpio -o --quiet -H newc")
	want, err := os.ReadFile(filepath.Join(src, "r7"))
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"gzip -3", "bzip2 -3", "xz -3 --check=crc32", "zstd -3 -q", "lzma -3", "lzop -3 -c", "lz4 -l -3 -c"} {
		t.Run(strings.Fields(command)[0], func(t *testing.T) {
			var data []byte
			for part := range 3 {
				data = append(data, run(t, src, arc[part*len(arc)/3:(part+1)*len(arc)/3], command)...)
			}
			i := mustRead(t, data)
			got := files(t, i, "r")
			if len(got) != 20 {
				t.Errorf("got %d files, want 20", len(got))
			}
			if !slices.ContainsFunc(got, func(f file) bool { return f.path == "r7" && bytes.Equal(f.data, want) }) {
				t.Error("a file differs")
			}
		})
	}
}

// TestReadLZ4FrameOfTool checks that an archive compressed by lz4 without
// -l, in the frame format, is told to need the legacy format.
func TestReadLZ4FrameOfTool(t *testing.T) {
	archive := run(t, randomFiles(t, 3, 100), nil, "find . | cpio -o --quiet -H newc")
	_, err := read(run(t, t.TempDir(), archive, "lz4 -c"))
	if err == nil || !strings.Contains(err.Error(), "lz4 frame format") {
		t.Errorf("got %v", err)
	}
}

// TestReadRAMDisksOfTools checks that filesystem images made by the real
// tools, which Linux mounts as RAM disks, compressed or not, are told to be
// such, as of the magics of identify_ramdisk_image().
func TestReadRAMDisksOfTools(t *testing.T) {
	src := randomFiles(t, 3, 100)
	for fs, command := range map[string]string{
		"ext2":     "mke2fs -q -F -t ext2 -d . ../img 256 && cat ../img && rm ../img",
		"squashfs": "mksquashfs . ../img -quiet -noappend >/dev/null && cat ../img && rm ../img",
	} {
		t.Run(fs, func(t *testing.T) {
			image := run(t, src, nil, command)
			for _, data := range [][]byte{image, gzipped(t, image)} {
				if _, err := read(data); !errors.Is(err, ErrRAMDisk) || !strings.Contains(err.Error(), fs+" filesystem") {
					t.Errorf("got %v", err)
				}
			}
		})
	}
}
