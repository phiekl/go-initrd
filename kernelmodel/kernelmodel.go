// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package kernelmodel models how Linux unpacks an initramfs into its rootfs
// (init/initramfs.c, unpack_to_rootfs() and its state machine). It's an
// oracle for testing unpackers, as package unpack, independent of this
// module's own initrd reading: it imports none of its packages, and finds
// the ends of compressed streams in its own way. Streams of lzop, lz4 and
// zstd are decompressed with those commands.
package kernelmodel

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Error is an error Linux would report, failing the unpacking.
type Error struct {
	Msg string
}

func (e *Error) Error() string {
	return "Initramfs unpacking failed: " + e.Msg
}

func fail(format string, args ...any) error {
	return &Error{fmt.Sprintf(format, args...)}
}

// errDecompressor is the error of a compressed stream that can't be
// decompressed.
var errDecompressor = &Error{"decompressor failed"}

type kind string

const (
	kindReg  kind = "reg"
	kindDir  kind = "dir"
	kindLnk  kind = "lnk"
	kindChr  kind = "chr"
	kindBlk  kind = "blk"
	kindFIFO kind = "fifo"
	kindSock kind = "sock"
)

var kinds = map[uint32]kind{
	0o100000: kindReg, 0o040000: kindDir, 0o120000: kindLnk, 0o020000: kindChr,
	0o060000: kindBlk, 0o010000: kindFIFO, 0o140000: kindSock,
}

type inode struct {
	kind     kind
	mode     uint32
	uid, gid uint32
	mtime    uint32
	rdev     [2]uint32
	data     []byte
	target   string
}

// deviceNumbers returns the major and minor numbers of a node Linux creates
// of the given ones: parse_header() makes its dev_t of them with MKDEV(), of
// 32 bits, of which the major number is the upper 12 bits, and the minor
// number the lower 20, so that larger numbers wrap.
func deviceNumbers(major, minor uint32) [2]uint32 {
	dev := major<<20 | minor
	return [2]uint32{dev >> 20, dev & (1<<20 - 1)}
}

// keepID is the uid or gid of chown() that keeps the existing one ((uid_t)-1,
// of chown_common()), of which new inodes are root's.
const keepID = 1<<32 - 1

// chown sets the owner of the header, as chown() does, but of fields of
// keepID.
func (n *inode) chown(h *header) {
	if h.uid != keepID {
		n.uid = h.uid
	}
	if h.gid != keepID {
		n.gid = h.gid
	}
}

// header is a cpio entry header.
type header struct {
	ino, mode, uid, gid, nlink, mtime, filesize   uint32
	devmajor, devminor, rdevmajor, rdevminor, nsz uint32
}

type linkKey struct {
	devmajor, devminor, ino, format uint32
}

type dirMtime struct {
	name  string
	mtime uint32
}

// Rootfs is the rootfs resulting from unpacking.
type Rootfs struct {
	paths     map[string]*inode
	links     map[linkKey]string
	dirMtimes []dirMtime
	// reset and nextReset are whether Linux's state and next_state are
	// Reset (after an entry, skipping zero padding), or else Start, which
	// they are initially, and after entries do_header() skips before any
	// other.
	reset, nextReset bool
}

// newRootfs returns an empty rootfs, of which the root is a root owned dir
// of mode 0755, of ramfs, or of tmpfs, 1777.
func newRootfs(tmpfs bool) *Rootfs {
	mode := uint32(0o755)
	if tmpfs {
		mode = 0o1777
	}
	return &Rootfs{paths: map[string]*inode{"": {kind: kindDir, mode: mode}}, links: map[linkKey]string{}}
}

// maxSymlinks is the number of symlinks Linux follows in a lookup at most
// (MAXSYMLINKS).
const maxSymlinks = 40

// resolve returns the path of the rootfs that the given name leads to, as
// Linux looks it up: of its parents, symlinks are followed (of which
// absolute targets are from the root, and empty ones lead to their dirs, as
// of pick_link()), ".." is the parent (of the root, the root), and they must
// be dirs, while the last component is as it is (but "." and ".."). It
// returns false if the lookup fails.
func (r *Rootfs) resolve(name string) (string, bool) {
	var real []string
	todo := strings.Split(name, "/")
	links := 0
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(real) > 0 {
				real = real[:len(real)-1]
			}
			continue
		}
		if !slices.ContainsFunc(todo, func(c string) bool { return c != "" && c != "." }) {
			// The last component.
			real = append(real, c)
			break
		}
		cur := strings.Join(append(slices.Clone(real), c), "/")
		n := r.paths[cur]
		switch {
		case n == nil:
			return "", false
		case n.kind == kindLnk:
			if links++; links > maxSymlinks {
				return "", false
			}
			if strings.HasPrefix(n.target, "/") {
				real = nil
			}
			todo = append(strings.Split(n.target, "/"), todo...)
		case n.kind != kindDir:
			return "", false
		default:
			real = append(real, c)
		}
	}
	return strings.Join(real, "/"), true
}

// cleanPath removes the path unless it's of the given kind ("" for any), as
// Linux's clean_path() does.
func (r *Rootfs) cleanPath(p string, k kind) {
	n := r.paths[p]
	if n == nil || n.kind == k || p == "" {
		// The root can't be removed (rmdir(".") fails).
		return
	}
	if n.kind == kindDir {
		for other := range r.paths {
			if strings.HasPrefix(other, p+"/") {
				// rmdir() of a non-empty dir fails, as in Linux.
				return
			}
		}
	}
	r.remove(p)
}

// leadsTo returns whether the name is still looked up as the path. Linux
// looks names up anew of each call, so that after clean_path() removed what
// the lookup went through (as a symlink "a" to "" or ".", of the name
// "a/a", which leads to it), the calls after it fail.
func (r *Rootfs) leadsTo(name, p string) bool {
	q, ok := r.resolve(name)
	return ok && q == p
}

func (r *Rootfs) entry(name string, h *header, body []byte) error {
	format := h.mode & 0o170000
	if name == "" {
		// The empty path, which every operation fails of, though
		// maybe_link() registers it, so that later hard links fail.
		if k := kinds[format]; k != kindDir && k != kindLnk && k != "" && h.nlink >= 2 {
			key := linkKey{h.devmajor, h.devminor, h.ino, format}
			if _, ok := r.links[key]; !ok {
				r.links[key] = "\x00"
			}
		}
		return nil
	}
	p, ok := r.resolve(name)
	perms := h.mode & 0o7777
	if !ok {
		// Creating anything without its parent fails, silently in Linux.
		return fail("parent directory missing for: %s", name)
	}
	// clean_path() of do_name(), also of unknown types.
	k, known := kinds[format]
	if !known {
		r.cleanPath(p, "unknown")
		return nil
	}
	// Whether the name no longer leads to p after clean_path().
	lost := false
	if k != kindLnk {
		r.cleanPath(p, k)
		lost = !r.leadsTo(name, p)
	}

	// maybeLink returns 1 if linked to an earlier hard link, -1 if that
	// failed, and 0 if it's not a later hard link.
	maybeLink := func() int {
		if h.nlink < 2 {
			return 0
		}
		key := linkKey{h.devmajor, h.devminor, h.ino, format}
		if old, ok := r.links[key]; ok {
			r.cleanPath(p, "")
			if lost || !r.leadsTo(name, p) {
				return -1
			}
			// link() fails if the path still exists (a non-empty dir), or
			// the earlier link doesn't, or is a dir. The name of the
			// earlier link is looked up anew (find_link()).
			oldp, ok := r.resolve(old)
			if n := r.paths[oldp]; ok && n != nil && n.kind != kindDir && r.paths[p] == nil {
				r.add(p, n)
				return 1
			}
			return -1
		}
		r.links[key] = name
		return 0
	}

	switch k {
	case kindReg:
		ml := maybeLink()
		if ml < 0 || lost {
			// Of which the open() fails.
			return nil
		}
		n := r.paths[p]
		if n != nil && n.kind == kindDir {
			// Opening a (non-empty) dir for writing fails, which skips the
			// entry.
			return nil
		}
		if n != nil && n.kind != kindReg {
			// A hard link of what's no longer a file, as the earlier link
			// was replaced, is opened for writing all the same: of a FIFO it
			// blocks, of a device it writes to it, and of a symlink to what
			// it points to, which isn't modeled.
			return fail("unmodeled: opening a hard link of a %s for writing: %s", n.kind, name)
		}
		// An existing file is opened (with O_TRUNC unless just linked), so
		// its inode, which hard links may share, is kept.
		if n == nil {
			n = &inode{kind: kindReg}
			r.add(p, n)
		}
		if len(body) > 0 || ml != 1 {
			n.data = body
		}
		n.mode, n.mtime = perms, h.mtime
		n.chown(h)
	case kindDir:
		if lost {
			// mkdir() fails, but the mtime is still set of the name at
			// the end, of whatever it leads to then.
			r.dirMtimes = append(r.dirMtimes, dirMtime{name, h.mtime})
			return nil
		}
		n := r.paths[p]
		if n == nil {
			n = &inode{kind: kindDir}
			r.add(p, n)
		}
		n.mode = perms
		n.chown(h)
		// Of the name, looked up anew at the end.
		r.dirMtimes = append(r.dirMtimes, dirMtime{name, h.mtime})
	case kindLnk:
		// Symlinks replace whatever exists (clean_path(collected, 0)), but
		// the rmdir() of a non-empty dir fails, and so does the symlink,
		// but the owner and mtime are still set, of the dir.
		r.cleanPath(p, "")
		if !r.leadsTo(name, p) {
			return nil
		}
		if n := r.paths[p]; n != nil {
			n.mtime = h.mtime
			n.chown(h)
			return nil
		}
		// The target is a C string, of which one of PATH_MAX bytes fails,
		// as getname_kernel() takes it as too long, with its NUL. An empty
		// one doesn't, unlike of symlink(2), as only getname() rejects
		// empty names, so that the symlink leads to its dir (see resolve).
		if target := cString(body); len(target) < pathMax {
			n := &inode{kind: kindLnk, mode: 0o777, mtime: h.mtime, target: target}
			n.chown(h)
			r.add(p, n)
		}
	default:
		if maybeLink() == 0 && !lost {
			// mknod() fails if the path exists (as a node of the same
			// type, or a non-empty dir), of which the owner, mode and
			// mtime are still set.
			n := r.paths[p]
			if n == nil {
				n = &inode{kind: k, rdev: deviceNumbers(h.rdevmajor, h.rdevminor)}
				r.add(p, n)
			}
			n.mode, n.mtime = perms, h.mtime
			n.chown(h)
		}
	}
	return nil
}

// finish sets the mtimes of the dir entries, as dir_utime() does at the end:
// of whatever is at their paths then (not following symlinks), in reverse
// order (as dir_add() adds to the head of the list), so that of a repeated
// dir, the first entry's applies.
func (r *Rootfs) finish() {
	for _, d := range slices.Backward(r.dirMtimes) {
		if p, ok := r.resolve(d.name); ok {
			if n := r.paths[p]; n != nil {
				n.mtime = d.mtime
			}
		}
	}
}

// add adds the inode at the path, and remove removes what's at the path, of
// which the parent's mtime becomes the time of the unpacking, which the model
// leaves 0, as for dirs of no dir entries at the end (see finish), as of the
// root without a "." entry.
func (r *Rootfs) add(p string, n *inode) {
	r.paths[p] = n
	r.touch(p)
}

func (r *Rootfs) remove(p string) {
	delete(r.paths, p)
	r.touch(p)
}

func (r *Rootfs) touch(p string) {
	parent := ""
	if i := strings.LastIndex(p, "/"); i >= 0 {
		parent = p[:i]
	}
	if n := r.paths[parent]; n != nil {
		n.mtime = 0
	}
}

// Entry is one path in a rootfs snapshot, independent of any dump encoding.
// Paths and targets are strings of arbitrary bytes. Hardlink is the first
// name of a regular inode, in byte order, or empty for the first name.
// Symlink mtimes are omitted; directory mtimes of zero are unknown.
type Entry struct {
	Path, Type             string
	Mode, UID, GID         uint32
	Rdev                   [2]uint32
	Size                   int64
	Hash, Hardlink, Target string
	Mtime                  int64
}

// Snapshot returns the rootfs as structured entries, sorted by path.
func (r *Rootfs) Snapshot() []Entry {
	paths := make([]string, 0, len(r.paths))
	for p := range r.paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	first := map[*inode]string{}
	entries := make([]Entry, 0, len(paths))
	for _, p := range paths {
		n := r.paths[p]
		e := Entry{Path: "/" + p, Type: string(n.kind), Mode: n.mode, UID: n.uid, GID: n.gid}
		if n.kind == kindChr || n.kind == kindBlk {
			e.Rdev = n.rdev
		}
		if n.kind == kindReg {
			sum := sha256.Sum256(n.data)
			e.Size, e.Hash = int64(len(n.data)), fmt.Sprintf("%x", sum)
			if f, ok := first[n]; ok {
				e.Hardlink = "/" + f
			} else {
				first[n] = p
			}
		}
		if n.kind == kindLnk {
			e.Target = n.target
		} else {
			e.Mtime = int64(n.mtime)
		}
		entries = append(entries, e)
	}
	return entries
}

// Dump returns the rootfs as one line per path with its metadata, sorted,
// without owners unless owner. The mtime of dirs is 0 of the time of the
// unpacking (see add). This diagnostic format isn't a serialization format.
func (r *Rootfs) Dump(owner bool) []string {
	entries := r.Snapshot()
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		fields := []string{e.Path, e.Type, fmt.Sprintf("%04o", e.Mode)}
		if owner {
			fields = append(fields, fmt.Sprintf("%d:%d", e.UID, e.GID))
		}
		if e.Type == "chr" || e.Type == "blk" {
			fields = append(fields, fmt.Sprintf("rdev=%d:%d", e.Rdev[0], e.Rdev[1]))
		}
		if e.Type == "reg" {
			fields = append(fields, fmt.Sprintf("size=%d sha256=%s", e.Size, e.Hash[:16]))
			if e.Hardlink != "" {
				fields = append(fields, "hardlink="+e.Hardlink)
			}
		}
		if e.Type == "lnk" {
			fields = append(fields, "-> "+e.Target)
		} else {
			fields = append(fields, fmt.Sprintf("mtime=%d", e.Mtime))
		}
		lines = append(lines, strings.Join(fields, " "))
	}
	return lines
}

// pathMax is Linux's PATH_MAX, the maximum length of names, and symlink
// targets, including the terminating NUL.
const pathMax = 4096

// cString returns b up to its first NUL, as Linux takes names (and targets).
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// parseEntry parses the cpio entry at pos of data (which must be 4-byte
// aligned in the stream), and applies it, as Linux's write_buffer() state
// machine does from do_start() to do_skip(). It returns the position after
// it, aligned.
func (r *Rootfs) parseEntry(data []byte, pos int) (int, error) {
	if pos+6 > len(data) || (string(data[pos:pos+6]) != "070701" && string(data[pos:pos+6]) != "070702") {
		return 0, fail("no cpio magic")
	}
	if pos+110 > len(data) {
		return 0, fail("truncated cpio header")
	}
	var fields [13]uint32
	for i := range fields {
		v, err := strconv.ParseUint(string(data[pos+6+8*i:pos+14+8*i]), 16, 32)
		if err != nil {
			return 0, fail("invalid cpio header")
		}
		fields[i] = uint32(v)
	}
	h := header{fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6],
		fields[7], fields[8], fields[9], fields[10], fields[11]}
	nameStart := pos + 110
	bodyStart := nameStart + int((h.nsz+1)&^3) + 2
	if bodyStart+int(h.filesize) > len(data) {
		return 0, fail("truncated cpio data")
	}
	body := data[bodyStart : bodyStart+int(h.filesize)]
	next := (bodyStart + int(h.filesize) + 3) &^ 3

	// do_header() skips entries of names of no or more than PATH_MAX bytes,
	// symlinks of longer targets, and entries other than of regular files
	// and symlinks with data.
	format := h.mode & 0o170000
	if h.nsz == 0 || h.nsz > pathMax || format == 0o120000 && h.filesize > pathMax ||
		format != 0o100000 && format != 0o120000 && h.filesize > 0 {
		// do_skip() to next_state.
		r.reset = r.nextReset
		return next, nil
	}
	// do_name() and do_symlink(), then do_skip() to Reset.
	r.reset, r.nextReset = true, true
	nameBytes := data[nameStart : nameStart+int(h.nsz)]
	if nameBytes[len(nameBytes)-1] != 0 {
		return 0, fail("malformed archive")
	}
	name := cString(nameBytes)
	// Only do_name() checks for the trailer, while symlinks go to
	// do_symlink(), so that a symlink of the name isn't one.
	if name == "TRAILER!!!" && format != 0o120000 {
		// free_hash()
		r.links = map[linkKey]string{}
		return next, nil
	}
	return next, r.entry(name, &h, body)
}

// parseEntries parses the cpio entries of data from pos, in the state of the
// Rootfs: in Reset (after an entry), zero padding is skipped (do_reset()),
// after which what follows must be 4-byte aligned, and unless it's an entry,
// parsing ends, while in Start, an entry must follow. As in Linux, the
// trailer is optional, and only resets the hard links. It returns the
// position where something else than an entry starts.
func (r *Rootfs) parseEntries(data []byte, pos int) (int, error) {
	for pos < len(data) {
		if r.reset {
			for pos < len(data) && data[pos] == 0 {
				pos++
			}
			if pos < len(data) && pos&3 != 0 {
				return 0, fail("broken padding")
			}
			if pos >= len(data) || data[pos] != '0' {
				return pos, nil
			}
			r.reset = false
		}
		var err error
		if pos, err = r.parseEntry(data, pos); err != nil {
			return 0, err
		}
	}
	return pos, nil
}

// Unpack returns the rootfs Linux would unpack of the initramfs data, or the
// error it would report. With early, only the leading uncompressed archives
// are unpacked, which is what the x86 early microcode loader
// (find_cpio_data()) can see.
// The rootfs is ramfs, as when root= is given (see Options.Tmpfs).
func Unpack(data []byte, early bool) (*Rootfs, error) {
	return UnpackWith(data, Options{Early: early})
}

// Options are the options of UnpackWith.
type Options struct {
	// Early makes only the leading uncompressed archives be unpacked (see
	// Unpack).
	Early bool
	// Builtin is the kernel's built-in initramfs, which Linux unpacks
	// before the initramfs (do_populate_rootfs()), each with
	// unpack_to_rootfs(), of its own hard links, and mtimes of dir entries
	// set at its end.
	Builtin []byte
	// Tmpfs makes rootfs tmpfs, of a root of mode 1777, as Linux makes it
	// (with CONFIG_TMPFS) unless root= is given (or a rootfstype= but
	// tmpfs), instead of ramfs, of a root of mode 0755.
	Tmpfs bool
}

// UnpackWith returns the rootfs Linux would unpack of the initramfs data, of
// the options, or the error it would report.
func UnpackWith(data []byte, opts Options) (*Rootfs, error) {
	r := newRootfs(opts.Tmpfs)
	if opts.Builtin != nil {
		if err := r.unpack(opts.Builtin, false); err != nil {
			return nil, err
		}
	}
	if err := r.unpack(data, opts.Early); err != nil {
		return nil, err
	}
	return r, nil
}

// unpack unpacks the initramfs data, as unpack_to_rootfs() does.
func (r *Rootfs) unpack(data []byte, early bool) error {
	r.links, r.dirMtimes, r.reset, r.nextReset = map[linkKey]string{}, nil, false, false
	pos := 0
	for pos < len(data) {
		switch {
		case data[pos] == '0' && pos&3 == 0:
			r.reset = false
			var err error
			if pos, err = r.parseEntries(data, pos); err != nil {
				return err
			}
			continue
		case data[pos] == 0:
			pos++
			continue
		case early:
			r.finish()
			return nil
		}
		out, end, err := decompress(data, pos)
		if err != nil {
			return err
		}
		pos = end
		// In the state of what came before (flush_buffer()), which must
		// be Reset after it.
		rest, err := r.parseEntries(out, 0)
		if err != nil {
			return err
		}
		if rest != len(out) {
			return fail("junk within compressed archive")
		}
		if !r.reset {
			return fail("junk at the end of compressed archive")
		}
	}
	r.finish()
	return nil
}

// decompress decompresses the single compressed stream at pos, as Linux's
// decompressors do, and returns the decompressed data and the position after
// the stream.
func decompress(data []byte, pos int) ([]byte, int, error) {
	if pos+2 > len(data) {
		return nil, 0, fail("invalid magic at start of compressed archive")
	}
	switch string(data[pos : pos+2]) {
	case "\x1f\x8b", "\x1f\x9e":
		return gunzip(data, pos)
	case "BZ":
		return bunzip2(data, pos)
	case "\x5d\x00":
		return unlzma(data, pos)
	case "\xfd\x37":
		return unxz(data, pos)
	case "\x89\x4c":
		return command(data, pos, "lzop", lzopEnd)
	case "\x02\x21":
		return command(data, pos, "lz4", lz4End)
	case "\x28\xb5":
		return command(data, pos, "zstd", zstdFrameEnd)
	}
	return nil, 0, fail("invalid magic at start of compressed archive")
}

// countingReader counts what's read from it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func gunzip(data []byte, pos int) ([]byte, int, error) {
	cr := &countingReader{r: bytes.NewReader(data[pos:])}
	// As a ByteReader, the gzip reader reads exactly the stream.
	br := bufio.NewReader(cr)
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, 0, errDecompressor
	}
	zr.Multistream(false)
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, 0, errDecompressor
	}
	return out, pos + cr.n - br.Buffered(), nil
}

// bunzip2 finds the end of the bzip2 stream by its end of stream marker (48
// bits at any bit offset, followed by the 32-bit CRC and padding to a byte),
// taking the first one of which the data before decompresses.
func bunzip2(data []byte, pos int) ([]byte, int, error) {
	const marker = 0x177245385090
	var window uint64
	for bit := 0; bit < (len(data)-pos)*8; bit++ {
		window = window<<1 | uint64(data[pos+bit/8]>>(7-bit%8)&1)
		if bit < 32+47 || window&(1<<48-1) != marker {
			continue
		}
		end := pos + (bit+1+32+7)/8
		if end > len(data) {
			break
		}
		if out, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(data[pos:end]))); err == nil {
			return out, end, nil
		}
	}
	return nil, 0, errDecompressor
}

func unlzma(data []byte, pos int) ([]byte, int, error) {
	cr := &countingReader{r: bytes.NewReader(data[pos:])}
	br := bufio.NewReader(cr)
	zr, err := lzma.NewReader(br)
	if err != nil {
		return nil, 0, errDecompressor
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, 0, errDecompressor
	}
	return out, pos + cr.n - br.Buffered(), nil
}

// unxz finds the end of the xz stream by its footer: the first 4-byte
// aligned "YZ" magic preceded by a stream footer with a valid CRC32 and the
// stream flags of the header, up to which the stream decodes, as Linux
// decodes it to its end. As data stored uncompressed (as of .xz files, as
// kernel modules) may have such footers, those up to which it doesn't
// decode are skipped. Linux only supports the CRC32 or no check.
func unxz(data []byte, pos int) ([]byte, int, error) {
	if pos+12 > len(data) || string(data[pos:pos+6]) != "\xfd7zXZ\x00" {
		return nil, 0, errDecompressor
	}
	flags := data[pos+6 : pos+8]
	if check := flags[1] & 0xf; check != 0 && check != 1 {
		return nil, 0, errDecompressor
	}
	for end := pos + 24; end <= len(data); end += 4 {
		footer := data[end-12 : end]
		if string(footer[10:]) != "YZ" || !bytes.Equal(footer[8:10], flags) ||
			crc32.ChecksumIEEE(footer[4:10]) != binary.LittleEndian.Uint32(footer[:4]) {
			continue
		}
		zr, err := xz.ReaderConfig{SingleStream: true}.NewReader(bytes.NewReader(data[pos:end]))
		if err != nil {
			return nil, 0, errDecompressor
		}
		if out, err := io.ReadAll(zr); err == nil {
			return out, end, nil
		}
	}
	return nil, 0, errDecompressor
}

// command decompresses the stream, of which end returns the end, with the
// given command (which must support -dc).
func command(data []byte, pos int, name string, end func([]byte, int) (int, error)) ([]byte, int, error) {
	e, err := end(data, pos)
	if err != nil {
		return nil, 0, err
	}
	cmd := exec.Command(name, "-dc")
	cmd.Stdin = bytes.NewReader(data[pos:e])
	out, err := cmd.Output()
	if err != nil {
		return nil, 0, errDecompressor
	}
	return out, e, nil
}

func readUint(data []byte, pos, size int, order binary.ByteOrder) (uint64, error) {
	if pos+size > len(data) {
		return 0, errDecompressor
	}
	var b [8]byte
	if order == binary.BigEndian {
		copy(b[8-size:], data[pos:pos+size])
		return binary.BigEndian.Uint64(b[:]), nil
	}
	copy(b[:], data[pos:pos+size])
	return binary.LittleEndian.Uint64(b[:]), nil
}

// lzopEnd returns the end of the lzop stream at pos, from its block headers.
func lzopEnd(data []byte, pos int) (int, error) {
	be := binary.BigEndian
	pos += 9 // the magic number
	version, err := readUint(data, pos, 2, be)
	if err != nil {
		return 0, err
	}
	b := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	newer := b(version >= 0x0940)
	// Version, library version, version needed to extract, method and level.
	pos += 2 + 2 + 2*newer + 1 + newer
	flags, err := readUint(data, pos, 4, be)
	if err != nil {
		return 0, err
	}
	// Flags, filter, mode and mtime.
	pos += 4 + 4*b(flags&0x800 != 0) + 4 + 4 + 4*newer
	// Name and header checksum.
	n, err := readUint(data, pos, 1, be)
	if err != nil {
		return 0, err
	}
	pos += 1 + int(n) + 4
	if flags&0x40 != 0 {
		// Extra field and its checksum.
		n, err := readUint(data, pos, 4, be)
		if err != nil {
			return 0, err
		}
		pos += 4 + int(n) + 4
	}
	for {
		dst, err := readUint(data, pos, 4, be)
		if err != nil {
			return 0, err
		}
		pos += 4
		if dst == 0 {
			break
		}
		src, err := readUint(data, pos, 4, be)
		if err != nil {
			return 0, err
		}
		pos += 4 + int(src)
		if flags&0x101 != 0 {
			pos += 4
		}
		if src < dst && flags&0x202 != 0 {
			pos += 4
		}
	}
	if pos > len(data) {
		return 0, errDecompressor
	}
	return pos, nil
}

// lz4End returns the end of the lz4 legacy data at pos as Linux's unlz4()
// finds it (lib/decompress_unlz4.c). The format has no end marker, so the
// chunks go on until fewer than 4 bytes are left or a chunk size is 0, which
// is left (as zero padding) for the state machine. Repeated magic numbers (of
// concatenated streams) are skipped.
func lz4End(data []byte, pos int) (int, error) {
	const magic = 0x184c2102
	pos += 4
	for len(data)-pos >= 4 {
		size := binary.LittleEndian.Uint32(data[pos:])
		switch {
		case size == magic:
			pos += 4
			continue
		case size == 0:
			return pos, nil
		}
		pos += 4 + int(size)
		if pos > len(data) {
			return 0, errDecompressor
		}
	}
	return pos, nil
}

// zstdFrameEnd returns the end of the zstd frame at pos (see RFC 8878).
func zstdFrameEnd(data []byte, pos int) (int, error) {
	d, err := readUint(data, pos+4, 1, binary.LittleEndian)
	if err != nil {
		return 0, err
	}
	single := int(d >> 5 & 1)
	// The magic number, descriptor, window descriptor, dictionary id and
	// frame content size.
	pos += 4 + 1 + (1 - single) + []int{0, 1, 2, 4}[d&3]
	pos += []int{single, 2, 4, 8}[d>>6]
	for {
		block, err := readUint(data, pos, 3, binary.LittleEndian)
		if err != nil {
			return 0, err
		}
		pos += 3
		switch block >> 1 & 3 {
		case 3:
			return 0, errDecompressor
		case 1:
			// RLE blocks contain a single byte.
			pos++
		default:
			pos += int(block >> 3)
		}
		if block&1 != 0 {
			break
		}
	}
	pos += 4 * int(d>>2&1)
	if pos > len(data) {
		return 0, errDecompressor
	}
	return pos, nil
}
