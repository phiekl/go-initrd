// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package unpack

import (
	"io/fs"
	"time"
)

// FS is what an Unpacker applies entries to. Names are relative to its root,
// as the Unpacker resolves them: their parents are real dirs. Errors are
// those of the corresponding system calls, as errors.Is tells them:
// fs.ErrNotExist, fs.ErrExist, syscall.ENOTDIR, syscall.EISDIR,
// syscall.EPERM and syscall.ENOTEMPTY.
type FS interface {
	Lstat(name string) (fs.FileInfo, error)
	// Stat follows a final symlink.
	Stat(name string) (fs.FileInfo, error)
	Mkdir(name string, perm fs.FileMode) error
	Remove(name string) error
	Symlink(target, name string) error
	Link(oldname, newname string) error
	Readlink(name string) (string, error)
	// Chmod, Chown and Chtimes follow a final symlink, as Linux's do. A uid
	// or gid of -1 (of 32 bits) keeps the existing one, as of chown(2).
	Chmod(name string, mode fs.FileMode) error
	Chown(name string, uid, gid int) error
	Lchown(name string, uid, gid int) error
	Chtimes(name string, mtime time.Time) error
	// Lchtimes fails with ENOTDIR if a parent isn't a dir, as Linux's lookup
	// does.
	Lchtimes(name string, mtime time.Time) error
	// Mknod creates a device node, FIFO or socket of the cpio mode, and the
	// device number in Linux's encoding (see Mkdev).
	Mknod(name string, mode uint32, dev uint64) error
	// WriteFile creates the file with the given permissions, or truncates an
	// existing one, writing the data. It fails if the name is of something
	// else than a file.
	WriteFile(name string, data Data, perm fs.FileMode) error
}

// Mkdev returns the device number of the given major and minor numbers, in
// Linux's encoding.
func Mkdev(major, minor uint32) uint64 {
	ma, mi := uint64(major), uint64(minor)
	return mi&0xff | (ma&0xfff)<<8 | (mi&^0xff)<<12 | (ma&^0xfff)<<32
}

// DevNumbers returns the major and minor numbers of the device number, of
// Linux's encoding (see Mkdev).
func DevNumbers(dev uint64) (major, minor uint32) {
	return uint32(dev>>8&0xfff | dev>>32&^0xfff), uint32(dev&0xff | dev>>12&^0xff)
}

// UnixMode returns the permissions and setuid, setgid and sticky bits of the
// mode, as of a Unix mode.
func UnixMode(m fs.FileMode) uint32 {
	mode := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		mode |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		mode |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		mode |= 0o1000
	}
	return mode
}
