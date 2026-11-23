// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package unpack

import (
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Node is an inode of a Tree. Names of hard links share one.
type Node struct {
	// Mode is the type, permissions and setuid, setgid and sticky bits.
	Mode     fs.FileMode
	UID, GID int
	Mtime    time.Time
	// Rdev is the device number of a device node, in Linux's encoding (see
	// DevNumbers).
	Rdev   uint64
	Target string
	// Data is the data of a file, read when used, or nil for an empty one.
	Data     *Data
	children map[string]*Node
}

// Size returns the size of the data of a file, or the length of the target
// of a symlink.
func (n *Node) Size() int64 {
	switch {
	case n.Data != nil:
		return n.Data.Entry.Size
	case n.Mode.Type() == fs.ModeSymlink:
		return int64(len(n.Target))
	}
	return 0
}

// Tree is an FS in memory, of metadata only: a file's data is a reference to
// the archive entry it's of. It acts as root, so owners, devices and all mode
// bits are always set. Its root is a dir of mode 0755, as of Linux's rootfs
// of ramfs.
type Tree struct {
	root *Node
	// now is the time of the unpacking, which is the mtime of new nodes, and
	// of dirs of which names are added or removed, as on disk.
	now time.Time
}

// NewTree returns an empty tree.
func NewTree() *Tree {
	now := time.Now()
	return &Tree{&Node{Mode: fs.ModeDir | 0o755, Mtime: now, children: map[string]*Node{}}, now}
}

// Root returns the root of the tree.
func (m *Tree) Root() *Node {
	return m.root
}

// nodeInfo is the fs.FileInfo of a Node, of which Sys returns it.
type nodeInfo struct {
	name string
	n    *Node
}

func (i nodeInfo) Name() string       { return i.name }
func (i nodeInfo) Size() int64        { return i.n.Size() }
func (i nodeInfo) Mode() fs.FileMode  { return i.n.Mode }
func (i nodeInfo) ModTime() time.Time { return i.n.Mtime }
func (i nodeInfo) IsDir() bool        { return i.n.Mode.IsDir() }
func (i nodeInfo) Sys() any           { return i.n }

// lookup looks up the name as Linux does: of its parents, symlinks are
// followed (absolute targets from the root, with Linux's limit of 40
// links), and ".." of the root is the root. The last component is followed
// if follow. It returns the dir the last component is in, the component,
// and its node, nil if missing; the dir is nil of the root, or a name
// ending in "..". It fails if a parent is missing, or isn't a dir.
func (m *Tree) lookup(op, name string, follow bool) (dir *Node, base string, n *Node, err error) {
	fail := func(errno syscall.Errno) (*Node, string, *Node, error) {
		return nil, "", nil, &fs.PathError{Op: op, Path: name, Err: errno}
	}
	dirs := []*Node{m.root}
	todo := strings.Split(name, "/")
	links := 0
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(dirs) > 1 {
				dirs = dirs[:len(dirs)-1]
			}
			continue
		}
		cur := dirs[len(dirs)-1]
		child := cur.children[c]
		last := !slices.ContainsFunc(todo, func(c string) bool { return c != "" && c != "." })
		if last && (child == nil || !follow || child.Mode.Type() != fs.ModeSymlink) {
			if len(todo) > 0 && child != nil && !child.Mode.IsDir() {
				// Of a trailing slash.
				return fail(syscall.ENOTDIR)
			}
			return cur, c, child, nil
		}
		switch {
		case child == nil:
			return fail(syscall.ENOENT)
		case child.Mode.Type() == fs.ModeSymlink:
			if links++; links > maxSymlinks {
				return fail(syscall.ELOOP)
			}
			if path.IsAbs(child.Target) {
				dirs = dirs[:1]
			}
			todo = append(strings.Split(child.Target, "/"), todo...)
		case !child.Mode.IsDir():
			return fail(syscall.ENOTDIR)
		default:
			dirs = append(dirs, child)
		}
	}
	return nil, "", dirs[len(dirs)-1], nil
}

// node returns the node of the name, failing if it's missing.
func (m *Tree) node(op, name string, follow bool) (*Node, error) {
	_, _, n, err := m.lookup(op, name, follow)
	if err == nil && n == nil {
		err = &fs.PathError{Op: op, Path: name, Err: syscall.ENOENT}
	}
	return n, err
}

// create adds the node by the name, of which the last component isn't
// followed, failing if it exists.
func (m *Tree) create(op, name string, n *Node) error {
	dir, base, old, err := m.lookup(op, name, false)
	switch {
	case err != nil:
		return err
	case old != nil:
		return &fs.PathError{Op: op, Path: name, Err: syscall.EEXIST}
	}
	dir.children[base], dir.Mtime = n, m.now
	return nil
}

func (m *Tree) Lstat(name string) (fs.FileInfo, error) {
	n, err := m.node("lstat", name, false)
	if err != nil {
		return nil, err
	}
	return nodeInfo{path.Base(name), n}, nil
}

func (m *Tree) Stat(name string) (fs.FileInfo, error) {
	n, err := m.node("stat", name, true)
	if err != nil {
		return nil, err
	}
	return nodeInfo{path.Base(name), n}, nil
}

func (m *Tree) Mkdir(name string, perm fs.FileMode) error {
	return m.create("mkdir", name, &Node{Mode: fs.ModeDir | perm&fs.ModePerm, Mtime: m.now, children: map[string]*Node{}})
}

func (m *Tree) Remove(name string) error {
	dir, base, n, err := m.lookup("remove", name, false)
	switch {
	case err != nil:
		return err
	case dir == nil:
		return &fs.PathError{Op: "remove", Path: name, Err: syscall.EBUSY}
	case n == nil:
		return &fs.PathError{Op: "remove", Path: name, Err: syscall.ENOENT}
	case len(n.children) > 0:
		return &fs.PathError{Op: "remove", Path: name, Err: syscall.ENOTEMPTY}
	}
	delete(dir.children, base)
	dir.Mtime = m.now
	return nil
}

func (m *Tree) Symlink(target, name string) error {
	return m.create("symlink", name, &Node{Mode: fs.ModeSymlink | 0o777, Mtime: m.now, Target: target})
}

// Link links to the old name itself, also of a symlink, as linkat(2) without
// AT_SYMLINK_FOLLOW does.
func (m *Tree) Link(oldname, newname string) error {
	n, err := m.node("link", oldname, false)
	if err != nil {
		return err
	}
	if n.Mode.IsDir() {
		return &fs.PathError{Op: "link", Path: oldname, Err: syscall.EPERM}
	}
	return m.create("link", newname, n)
}

func (m *Tree) Readlink(name string) (string, error) {
	n, err := m.node("readlink", name, false)
	if err != nil {
		return "", err
	}
	if n.Mode.Type() != fs.ModeSymlink {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: syscall.EINVAL}
	}
	return n.Target, nil
}

func (m *Tree) Chmod(name string, mode fs.FileMode) error {
	n, err := m.node("chmod", name, true)
	if err != nil {
		return err
	}
	n.Mode = n.Mode.Type() | mode&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)
	return nil
}

func (m *Tree) chown(name string, uid, gid int, follow bool) error {
	n, err := m.node("chown", name, follow)
	if err != nil {
		return err
	}
	// Of each, but of -1 (of 32 bits, as Linux takes it), which keeps it.
	if uint32(uid) != 1<<32-1 {
		n.UID = uid
	}
	if uint32(gid) != 1<<32-1 {
		n.GID = gid
	}
	return nil
}

func (m *Tree) Chown(name string, uid, gid int) error  { return m.chown(name, uid, gid, true) }
func (m *Tree) Lchown(name string, uid, gid int) error { return m.chown(name, uid, gid, false) }

func (m *Tree) chtimes(name string, mtime time.Time, follow bool) error {
	n, err := m.node("utimensat", name, follow)
	if err != nil {
		return err
	}
	n.Mtime = mtime
	return nil
}

func (m *Tree) Chtimes(name string, mtime time.Time) error  { return m.chtimes(name, mtime, true) }
func (m *Tree) Lchtimes(name string, mtime time.Time) error { return m.chtimes(name, mtime, false) }

func (m *Tree) Mknod(name string, mode uint32, dev uint64) error {
	var t fs.FileMode
	switch modeType := mode & 0o170000; modeType {
	case 0o020000:
		t = fs.ModeDevice | fs.ModeCharDevice
	case 0o060000:
		t = fs.ModeDevice
	case 0o010000:
		t = fs.ModeNamedPipe
	case 0o140000:
		t = fs.ModeSocket
	default:
		return &fs.PathError{Op: "mknod", Path: name, Err: syscall.EINVAL}
	}
	n := &Node{Mode: t | fs.FileMode(mode&0o777), Mtime: m.now}
	if t&fs.ModeDevice != 0 {
		n.Rdev = dev
	}
	return m.create("mknod", name, n)
}

// WriteFile follows a final symlink, as open(2) does, creating a missing
// target. Data of a checksum is read to check it once the file is opened,
// as writing it on disk does, as a reference that's replaced, removed or of
// an empty file isn't read later.
func (m *Tree) WriteFile(name string, data Data, perm fs.FileMode) error {
	dir, base, n, err := m.lookup("open", name, true)
	switch {
	case err != nil:
		return err
	case n == nil:
		n = &Node{Mode: perm & fs.ModePerm}
		dir.children[base], dir.Mtime = n, m.now
	case n.Mode.IsDir():
		return &fs.PathError{Op: "open", Path: name, Err: syscall.EISDIR}
	case !n.Mode.IsRegular():
		return fmt.Errorf("%s is a %s, not a file", name, FileTypeName(n.Mode))
	}
	if data.Entry.HasCheck {
		if _, err := io.Copy(io.Discard, data.Reader()); err != nil {
			return err
		}
	}
	n.Data, n.Mtime = nil, m.now
	if data.Entry.Size > 0 {
		n.Data = &data
	}
	return nil
}

// Walk calls fn of each name of the tree, but the root, in sorted order, of
// dirs before their contents. Names are relative to the root, unless the
// dir's contents are skipped when fn returns fs.SkipDir of it. Names of a
// node of several are hard links.
func (m *Tree) Walk(fn func(name string, n *Node) error) error {
	var walk func(dir string, n *Node) error
	walk = func(dir string, n *Node) error {
		for _, c := range slices.Sorted(maps.Keys(n.children)) {
			name := path.Join(dir, c)
			child := n.children[c]
			if err := fn(name, child); err == fs.SkipDir {
				continue
			} else if err != nil {
				return err
			}
			if child.Mode.IsDir() {
				if err := walk(name, child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk("", m.root)
}

var _ FS = (*Tree)(nil)
