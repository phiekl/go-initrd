// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package cpio

import (
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

// BlockSize is the size archives are padded to by Writer, as GNU cpio does.
// It's a multiple of 4, so that any following data is aligned as Linux
// requires.
const BlockSize = 512

// ErrWriteTooLong is returned when more data is written than the size given
// in the entry's header.
var ErrWriteTooLong = errors.New("cpio: write too long")

// Writer writes an archive in the newc format.
type Writer struct {
	w         io.Writer
	written   int64
	remaining int64
	err       error
}

// NewWriter returns a Writer writing to w.
func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w}
}

func (w *Writer) write(p []byte) error {
	if w.err != nil {
		return w.err
	}
	n, err := w.w.Write(p)
	w.written += int64(n)
	w.err = err
	return err
}

func (w *Writer) pad(align int64) error {
	return w.write(make([]byte, (align-w.written%align)%align))
}

// WriteHeader writes the header of the given entry, after which Size bytes of
// data are to be written with Write. The data offset of the entry is ignored.
func (w *Writer) WriteHeader(e *Entry) error {
	if w.remaining > 0 {
		return fmt.Errorf("cpio: %d bytes of data missing", w.remaining)
	}
	// The newc format has 32-bit sizes and mtimes (unsigned, as Linux reads
	// them).
	if e.Size < 0 || e.Size > math.MaxUint32 {
		return fmt.Errorf("cpio: the size of entry %q is %d bytes, beyond the newc format's 4 GiB", e.Name, e.Size)
	}
	if e.Mtime < 0 || e.Mtime > math.MaxUint32 {
		return fmt.Errorf("cpio: the mtime of entry %q is %s, out of the newc format's range of 1970 to 2106",
			e.Name, time.Unix(e.Mtime, 0).UTC().Format(time.DateTime))
	}
	if err := w.pad(4); err != nil {
		return err
	}
	header := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		e.Inode, e.Mode, e.UID, e.GID, e.Nlink, uint32(e.Mtime), uint32(e.Size),
		e.DevMajor, e.DevMinor, e.RdevMajor, e.RdevMinor, len(e.Name)+1, 0)
	if err := w.write([]byte(header + e.Name + "\x00")); err != nil {
		return err
	}
	if err := w.pad(4); err != nil {
		return err
	}
	w.remaining = e.Size
	return nil
}

// Write writes data of the current entry.
func (w *Writer) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, ErrWriteTooLong
	}
	if err := w.write(p); err != nil {
		return 0, err
	}
	w.remaining -= int64(len(p))
	return len(p), nil
}

// Close writes the trailer entry and pads the archive to BlockSize. It
// doesn't close the underlying writer.
func (w *Writer) Close() error {
	if err := w.WriteHeader(&Entry{Name: Trailer, Nlink: 1}); err != nil {
		return err
	}
	return w.pad(BlockSize)
}
