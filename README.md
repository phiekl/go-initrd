<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# go-initrd

`pxy.se/go/initrd` is a Go library for reading Linux initramfs images. Use it
to inspect individual cpio archives or unpack them into a directory tree as
Linux does at boot.

An image can contain a mix of uncompressed archives and compressed streams,
with zero padding between them. The library supports bzip2, gzip, legacy
lz4, lzma, lzo, xz and zstd. It can also recover archives from some images
that Linux rejects. See [Differences from Linux](#differences-from-linux).

## Example

List the archives in an initrd in order. `initrd.Read` takes an `io.ReaderAt`,
its size and a function that provides temporary storage for each compressed
part. Keep the input and temporary files open while using the archives.

```go
import (
	"context"
	"fmt"
	"os"

	"pxy.se/go/initrd"
)

func listArchives(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}

	var temps []*os.File
	defer func() {
		for _, temp := range temps {
			temp.Close()
			os.Remove(temp.Name())
		}
	}()

	image, err := initrd.Read(ctx, f, info.Size(), func() (initrd.Temp, error) {
		temp, err := os.CreateTemp("", "initrd-*")
		if err != nil {
			return nil, err
		}
		temps = append(temps, temp)
		return temp, nil
	})
	if err != nil {
		return err
	}
	for n, archive := range image.Archives() {
		fmt.Printf("Archive %d: %d entries\n", n, len(archive.Entries))
	}
	return nil
}
```

## Packages

- `initrd` splits an image into parts and archives. It reports distinct
  errors for lz4 data of the frame format and filesystem images that Linux
  would mount as RAM disks. `ArchiveSet` selects archives by their numbers,
  counted from 0, with expressions such as `1`, `0,2`, `2-` or `-3`.
- `cpio` reads the newc, crc and odc formats, and writes newc and crc. It
  reads names, padding and trailers as Linux does.
- `unpack` applies archive entries to a directory tree as Linux unpacks them
  into its rootfs. It resolves each path anew, following parent symlinks, and
  removes existing entries of a different type. A trailer resets hard link
  matching, and directory mtimes are set at the end. By default it skips
  entries whose parents are missing. Set `CreateParents` to create those
  directories. `Tree` implements `FS` in memory and reads file contents from
  the original archives. Callers can implement `FS` for a directory on disk.
- `kernelmodel` models Linux's `init/initramfs.c` independently of the other
  packages, for tests to check unpacking against. It finds the ends of
  compressed streams in its own way, and runs lzop, lz4 and zstd to
  decompress streams of those formats.

## Differences from Linux

The library can recover data in several cases where Linux stops unpacking.

- An archive continued in the next stream of the same compression is read
  whole, even if the first stream ends partway through a header's magic
  bytes. Linux fails at the end of the first stream with "junk at the end
  of compressed archive".
- An uncompressed archive may start at any offset. Linux takes only those
  at multiples of 4 from the start of the initrd or of the decompressed
  data, and fails at others.
- The library reads odc archives and any archives that follow them. Linux
  stops at the first odc header. To return only the archives before it, call
  `ReadWith` with `Options.StopAtODC` set. If the header is inside a compressed
  stream, the stream is still decompressed in full.

Header fields of newc and crc must be hex digits throughout, as current
Linux requires ("damaged header"). Older Linux read each up to its first
other character, and unpacked images that fail here. Those of odc, which
Linux doesn't unpack at all, must be octal digits throughout.

## Input and temporary storage

The library opens no files. A restricted process can open its input and
temporary files before applying its restrictions, then supply them to
`Read`. The caller owns the temporary storage and closes it even if `Read`
fails.

`unpack.Unpacker.Unpack` keeps its context in the `unpack.Data` for each
file. Keep that context active until you finish reading from the tree.

A stream of lzma, xz or zstd declares the dictionary, or window, that
decompressing it needs. It can be up to 4 GiB for lzma and xz, and larger
for zstd. To limit the memory a stream may take, set `Options.MaxWindow`
and call `ReadWith`. A stream that declares more then fails.
`NewReaderWith` and `DecompressWith` take the same option.

## Stream boundaries

The reader finds the end of each compressed stream, then skips any zero
padding before looking for the next part. `TestDecompressEnd` checks the
exact end offsets.

- gzip, bzip2, lzma, lzop and xz read through `io.ByteReader` one stream
  and no byte past its end, as does zstd one frame. `zstdFrameEnd` finds a
  frame's end beforehand, to report truncated frames.
- Legacy lz4 has no end marker. `lz4LegacyEnd` bounds its reader, as it ends
  at the end of the data or at zero padding.

## Testing

```
make test
make vet
INITRD_REQUIRE_TOOLS=1 make test
make fuzz                    # each target for FUZZTIME, default 10s
```

Tests compare with GNU cpio, bzip2, gzip, lz4, lzma/xz, lzop and zstd, and
use mke2fs and mksquashfs to generate RAM disk images. Tests that need a
missing external tool are skipped, unless `INITRD_REQUIRE_TOOLS=1` is set,
as it is in CI.

Tests check `unpack` against `kernelmodel` with fixed inputs. `FuzzModel`
generates images Linux accepts, with repeated and replaced entries, hard
links, symlinks, devices and multiple archives, compressed or uncompressed.

## Conventions

Compression formats other than gzip come from `pxy.se/go/compress`. Copy
code only when no suitable dependency exists, and keep its copyright notices
and license. Return errors for expected failures. A panic means there is a
bug.
