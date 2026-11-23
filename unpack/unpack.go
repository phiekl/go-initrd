// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package unpack applies the entries of cpio archives to a directory tree as
// Linux does when unpacking an initramfs into its rootfs (init/initramfs.c):
// of names looked up anew for each entry, through symlinks, what's in an
// entry's place removed unless of its type, hard links by their inodes until
// a trailer, and dir mtimes set at the end.
package unpack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"pxy.se/go/initrd/cpio"
)

// Options are the options of an Unpacker.
type Options struct {
	// Warn, if set, is given what Linux skips, or does unlike what's
	// unpacked to, as slog's messages and key-value pairs. Names of entries
	// are of type Name.
	Warn func(msg string, args ...any)
	// AsRoot makes owners be set, and restrictive dir modes at once. Without,
	// those of dirs that aren't writable and searchable by their owners are
	// set in Finish, for what's in them to be unpacked.
	AsRoot bool
	// CreateParents makes missing parent dirs of entries be created, of mode
	// 0755, unlike Linux, which skips the entries. Parents lists them.
	CreateParents bool
	// Unextractable, if set, is given what of an entry can't be set (as
	// "the setuid bit"), or "" if the entry can't be created, as without
	// privileges. Unpacking continues if it returns nil, and else stops with
	// its error. If not set, unpacking stops with an *UnextractableError.
	Unextractable func(e *cpio.Entry, what string, err error) error
	// RootEntry, if set, is given each entry applied to the root.
	RootEntry func(e *cpio.Entry)
}

// Name is the name of an entry in a warning, as it's in the archive, of
// any bytes.
type Name string

// EntryError is the error of an entry that couldn't be applied.
type EntryError struct {
	Name string
	// Excluded is whether the entry was excluded (see Unpacker.Unpack).
	Excluded bool
	Err      error
}

func (e *EntryError) Error() string {
	if e.Excluded {
		return fmt.Sprintf("excluded entry %q: %v", e.Name, e.Err)
	}
	return fmt.Sprintf("entry %q: %v", e.Name, e.Err)
}

func (e *EntryError) Unwrap() error { return e.Err }

// UnextractableError is the error of an entry that can't be extracted as it
// is, e.g. a device node without root privileges (see
// Options.Unextractable).
type UnextractableError struct {
	Name string
	// What is what of the entry can't be set (e.g. "the setuid bit"), or
	// empty if the entry can't be created at all.
	What string
	Err  error
}

func (e *UnextractableError) Error() string {
	if e.What != "" {
		return fmt.Sprintf("%s of entry %q can't be set: %v", e.What, e.Name, unwrapPathError(e.Err))
	}
	return fmt.Sprintf("entry %q can't be extracted: %v", e.Name, unwrapPathError(e.Err))
}

func (e *UnextractableError) Unwrap() error { return e.Err }

// stopError is an error that stops unpacking as it is, of an entry that can't
// be extracted (see Options.Unextractable).
type stopError struct {
	err error
}

func (e stopError) Error() string { return e.err.Error() }

// unwrapPathError reduces a *fs.PathError to its underlying cause.
func unwrapPathError(err error) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return pathErr.Err
	}
	return err
}

// Data is the data of a file entry of an archive.
type Data struct {
	Archive *cpio.Archive
	Entry   cpio.Entry
	// ctx is the context of the unpacking, of which reading stops.
	ctx context.Context
}

// Reader returns a reader of the data, failing at its end of a bad checksum,
// and with the cause of the context of the unpacking once it's done, also
// after Unpack has returned.
func (d Data) Reader() io.Reader {
	r := d.Archive.CheckedData(&d.Entry)
	if d.ctx == nil {
		return r
	}
	return contextReader{d.ctx, r}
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

// data returns the data of the entry of the archive.
func (u *Unpacker) data(a *cpio.Archive, e *cpio.Entry) Data {
	return Data{Archive: a, Entry: *e, ctx: u.ctx}
}

// warn gives a warning to Options.Warn.
func (u *Unpacker) warn(msg string, args ...any) {
	if u.opts.Warn != nil {
		u.opts.Warn(msg, args...)
	}
}

// HasRoot reports whether an entry was applied to the root.
func (u *Unpacker) HasRoot() bool {
	return u.hasRoot
}

// Parents returns the parent dirs created for entries (see
// Options.CreateParents) that are still dirs, without entries of their own,
// sorted.
func (u *Unpacker) Parents() []string {
	var paths []string
	for p := range u.parents {
		if u.isDir(p) {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	return paths
}

// LinkKey identifies the hard links of a file, as Linux does.
type LinkKey struct {
	major, minor, inode, fileType uint32
}

// Unpacker applies cpio entries to an FS as Linux does when unpacking an
// initramfs (do_name() and friends in init/initramfs.c).
// Archive names in links and dirTimes are resolved again when used. Paths in
// dirModes, parents and emptyLinks have already been resolved relative to root.
type Unpacker struct {
	root FS
	opts Options
	// ctx is the context of the archive being unpacked, or of Finish.
	ctx context.Context
	// links records the first archive name for each hard-link key, not an
	// inode reference: that name may have been replaced before a later link.
	// An empty name records a skipped entry whose later links must fail.
	links map[LinkKey]string
	// pending records excluded hard links of keys without a first name yet:
	// of files the data, for the first selected link without data, and of
	// special nodes the first link, of which Linux applies the attributes
	// only, for the first selected link.
	pending map[LinkKey]Data
	// noTrailer keeps links across archives until a trailer resets them.
	noTrailer bool
	dirTimes  []dirTime
	// dirModes defers restrictive attributes when not AsRoot so
	// directories stay writable, with one entry per resolved path. Replacing a
	// symlink in the archive name doesn't redirect these attributes.
	// cleanPath drops these attributes when it removes the directory, but
	// leaves dirTimes to resolve the archive name again at finish time.
	dirModes []dirMode
	hasRoot  bool
	// parents tracks directories created without archive entries, of
	// CreateParents (see Parents).
	parents map[string]bool
	// emptyLinks represents empty-target symlinks, which Linux creates but
	// host filesystems reject. They resolve to their parent and prevent it
	// from being treated as empty during replacement.
	emptyLinks map[string]bool
}

// dirTime retains an archive name, resolved again at finish time as Linux's
// dir_utime() does. Its mtime applies to whatever then occupies that name.
// Finish applies these in reverse order, so the first repeated entry wins.
type dirTime struct {
	name  string
	mtime time.Time
}

type dirMode struct {
	path  string
	entry cpio.Entry
}

// New returns an unpacker applying entries to root, an empty directory
// tree, or one of what Linux unpacks before, as its rootfs.
func New(root FS, opts Options) *Unpacker {
	return &Unpacker{root: root, opts: opts, ctx: context.Background()}
}

// unextractable reports an entry or attribute that cannot be preserved, to
// Options.Unextractable, or else as an *UnextractableError.
func (u *Unpacker) unextractable(e *cpio.Entry, what string, err error) error {
	if u.opts.Unextractable == nil {
		return stopError{&UnextractableError{e.Name, what, err}}
	}
	if err := u.opts.Unextractable(e, what, err); err != nil {
		return stopError{err}
	}
	return nil
}

// owner returns the description of the owner of the entry.
func owner(e *cpio.Entry) string {
	return fmt.Sprintf("the owner %d:%d", e.UID, e.GID)
}

// specialBits returns the description of the setuid, setgid and sticky bits
// of the mode, e.g. "the setuid bit" or "the setuid and setgid bits".
func specialBits(mode uint32) string {
	var bits []string
	for _, b := range []struct {
		bit  uint32
		name string
	}{{0o4000, "setuid"}, {0o2000, "setgid"}, {0o1000, "sticky"}} {
		if mode&b.bit != 0 {
			bits = append(bits, b.name)
		}
	}
	if len(bits) == 1 {
		return "the " + bits[0] + " bit"
	}
	return "the " + strings.Join(bits[:len(bits)-1], ", ") + " and " + bits[len(bits)-1] + " bits"
}

// notPermitted returns whether err is of an operation needing privileges
// (EINVAL is the error of chown to an owner not mapped in a user namespace).
func notPermitted(err error, invalid bool) bool {
	return errors.Is(err, syscall.EPERM) || invalid && errors.Is(err, syscall.EINVAL)
}

// Unpack unpacks the entries of the archive, of which those selected
// reports false of are excluded, as by a filter: of their hard links, what
// Linux applies to the selected links is applied (see Options). A nil
// selected selects all. Of an entry that fails, the error is an *EntryError,
// but those of Options.Unextractable and *UnextractableError, given as they
// are. It stops with the cause of ctx once ctx is done.
func (u *Unpacker) Unpack(ctx context.Context, a *cpio.Archive, selected func(e *cpio.Entry) bool) error {
	u.ctx = ctx
	defer func() { u.ctx = context.Background() }()
	// The hard links are looked up within the same archive, and the archives
	// before it without a trailer, as Linux only resets them at trailers.
	if !u.noTrailer {
		u.links = map[LinkKey]string{}
		u.pending = map[LinkKey]Data{}
	}
	defer func() { u.noTrailer = !a.Trailer }()
	for _, e := range a.Entries {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if selected != nil && !selected(&e) {
			if err := u.excluded(a, &e); err != nil {
				return entryError(&e, true, err)
			}
			continue
		}
		if err := u.entry(a, &e); err != nil {
			return entryError(&e, false, err)
		}
	}
	return nil
}

// entryError returns the error of an entry, as Unpack does.
func entryError(e *cpio.Entry, excluded bool, err error) error {
	if s, ok := errors.AsType[stopError](err); ok {
		return s.err
	}
	return &EntryError{Name: e.Name, Excluded: excluded, Err: err}
}

// Finish applies deferred timestamps and directory attributes, and sets the
// default root mode when needed, after the last archive.
func (u *Unpacker) Finish() error {
	// Resolve archive names again, without following the final symlink.
	// A replacement receives the timestamp; the first repeated entry wins.
	for _, d := range slices.Backward(u.dirTimes) {
		p, err := u.resolve(d.name)
		if err == nil {
			err = u.root.Lchtimes(p, d.mtime)
		}
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, errLookup) {
			// The path no longer leads anywhere, as when a parent was
			// replaced by a file.
			continue
		} else if mtimeUnsupported(err) {
			u.warn("not setting the mtime of a dir entry, which can't be set of what replaced it", "entry", Name(d.name), "error", unwrapPathError(err))
		} else if err != nil {
			return err
		}
	}
	// Subdirs before their parents, as these may become inaccessible, by
	// their real paths, through which only their ancestors are accessed.
	depth := func(p string) int {
		if p == "." {
			return 0
		}
		return strings.Count(p, "/") + 1
	}
	slices.SortStableFunc(u.dirModes, func(a, b dirMode) int { return depth(b.path) - depth(a.path) })
	for _, d := range u.dirModes {
		if err := u.setOwnerMode(d.path, &d.entry); errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			// Which can't happen, as the dirs aren't removed with their
			// deferred modes, and their ancestors can't be.
			u.warn("not setting the mode of a dir that no longer exists", "path", d.path)
		} else if err != nil {
			return err
		}
	}
	if !u.hasRoot {
		// The mode of the root of Linux's rootfs.
		return u.root.Chmod(".", 0o755)
	}
	return nil
}

// maxSymlinks is the number of symlinks Linux follows in a lookup at most
// (MAXSYMLINKS).
const maxSymlinks = 40

// errLookup means Linux cannot resolve an entry's name, for example through
// a non-directory or a symlink loop. Such entries are skipped.
var errLookup = errors.New("the lookup of the path fails")

// resolve looks up an archive name relative to the extraction root, returning
// "." for the root. It follows parent symlinks, including absolute and virtual
// empty targets, with Linux's 40-link limit. The final component is not followed.
// Missing parents are treated as directories for mkdirParents to create.
// Invalid traversal returns errLookup; ".." cannot climb above the root.
func (u *Unpacker) resolve(name string) (string, error) {
	var real []string
	todo := strings.Split(name, "/")
	missing := false
	for links := 0; len(todo) > 0; {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if missing {
				// Linux rejects ".." after a missing parent component.
				return "", errLookup
			}
			if len(real) > 0 {
				real = real[:len(real)-1]
			}
			continue
		}
		if missing || !slices.ContainsFunc(todo, func(c string) bool { return c != "" && c != "." }) {
			// The last component, or of a parent that doesn't exist.
			real = append(real, c)
			continue
		}
		cur := path.Join(path.Join(real...), c)
		if u.emptyLinks[cur] {
			if links++; links > maxSymlinks {
				return "", errLookup
			}
			continue
		}
		fi, err := u.root.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			missing = true
			real = append(real, c)
		case err != nil:
			return "", err
		case fi.Mode().Type() == fs.ModeSymlink:
			if links++; links > maxSymlinks {
				return "", errLookup
			}
			target, err := u.root.Readlink(cur)
			if err != nil {
				return "", err
			}
			if path.IsAbs(target) {
				real = nil
			}
			todo = append(strings.Split(target, "/"), todo...)
		case !fi.IsDir():
			return "", errLookup
		default:
			real = append(real, c)
		}
	}
	if len(real) == 0 {
		return ".", nil
	}
	return path.Join(real...), nil
}

// lostWarning is the warning of an entry of which the name no longer leads to
// its path after what was there was removed (see leadsTo).
const lostWarning = "skipping entry of which the lookup of the path fails after removing what was in its place, which the lookup went through, as Linux does"

// leadsTo returns whether the name is still resolved to p. Linux looks names
// up anew of each call, so that after clean_path() removed what the lookup
// went through (as a symlink "a" to "" or ".", of the name "a/a", which leads
// to it), the calls after it fail.
func (u *Unpacker) leadsTo(name, p string) bool {
	q, err := u.resolve(name)
	return err == nil && q == p
}

// cleanPath removes p unless its type matches fileType (0 removes any type).
// Removing a directory drops its deferred mode and parent record, but retains
// its deferred mtime. Non-empty directories cannot be removed; virtual empty
// symlinks count as contents.
func (u *Unpacker) cleanPath(p string, fileType uint32) {
	if u.emptyLinks[p] {
		delete(u.emptyLinks, p)
		return
	}
	fi, err := u.root.Lstat(p)
	if err != nil {
		return
	}
	if fi.IsDir() {
		for l := range u.emptyLinks {
			if strings.HasPrefix(l, p+"/") {
				return
			}
		}
	}
	if fileType == 0 || modeType(fi.Mode()) != fileType {
		if u.root.Remove(p) == nil && fi.IsDir() {
			u.dirModes = slices.DeleteFunc(u.dirModes, func(d dirMode) bool { return d.path == p })
			delete(u.parents, p)
		}
	}
}

// fileTypeName returns the name of the file type of the given mode, as in
// "dir" or "fifo".
func FileTypeName(m fs.FileMode) string {
	return cpio.TypeOf(modeType(m)).String()
}

// modeType returns the cpio file type bits of the given file mode.
func modeType(m fs.FileMode) uint32 {
	switch m.Type() {
	case fs.ModeDir:
		return 0o040000
	case fs.ModeSymlink:
		return 0o120000
	case fs.ModeDevice | fs.ModeCharDevice:
		return 0o020000
	case fs.ModeDevice:
		return 0o060000
	case fs.ModeNamedPipe:
		return 0o010000
	case fs.ModeSocket:
		return 0o140000
	}
	return 0o100000
}

// HardLinkKey identifies entries eligible for hard linking: regular files
// and special nodes with at least two links.
func HardLinkKey(e *cpio.Entry) (LinkKey, bool) {
	t := e.Type()
	if e.Nlink < 2 || t == cpio.TypeDir || t == cpio.TypeSymlink || t == cpio.TypeUnknown {
		return LinkKey{}, false
	}
	return LinkKey{e.DevMajor, e.DevMinor, e.Inode, e.Mode & cpio.ModeType}, true
}

// linkResult tells the caller whether to create, write or skip the entry.
type linkResult uint8

const (
	// linkNone means no earlier link; create or update the path.
	linkNone linkResult = iota
	// linkCreated links to the earlier name; files may still write data.
	linkCreated
	// linkSkipped means linking failed and was warned about; skip the entry.
	linkSkipped
)

// maybeLink applies Linux's maybe_link() for regular files and special nodes.
// It records the first archive name or resolves it again to create a later
// link. A failed link is warned about and the caller must skip the entry.
func (u *Unpacker) maybeLink(p string, e *cpio.Entry) linkResult {
	if e.Nlink < 2 {
		return linkNone
	}
	key := LinkKey{e.DevMajor, e.DevMinor, e.Inode, e.Mode & cpio.ModeType}
	old, ok := u.links[key]
	if !ok {
		// By its name, which is looked up anew when linked, as Linux does
		// (find_link()).
		u.links[key] = e.Name
		return linkNone
	}
	// Repeating the first name removes it before linking, so linking fails.
	u.cleanPath(p, 0)
	var err error
	if !u.leadsTo(e.Name, p) {
		err = errLookup
	} else if old == "" {
		// Of an entry of an empty name, which was skipped.
		err = errors.New("the first link has an empty name")
	} else {
		var oldPath string
		if oldPath, err = u.resolve(old); err == nil {
			err = u.root.Link(oldPath, p)
		}
	}
	if err != nil {
		u.warn("skipping hard link that can't be created, as Linux does", "entry", Name(e.Name), "error", unwrapPathError(err))
		return linkSkipped
	}
	return linkCreated
}

// linuxDevNumbers returns the device numbers of the node Linux creates of
// the given ones. parse_header() makes a dev_t of them with MKDEV(), of 32
// bits, of a 12-bit major and a 20-bit minor number, so that larger numbers
// wrap.
func linuxDevNumbers(major, minor uint32) (uint32, uint32) {
	dev := major<<20 | minor
	return dev >> 20, dev & (1<<20 - 1)
}

// errMissingParent is the error of a parent dir that's missing, of which
// Linux skips the entry.
var errMissingParent = errors.New("a parent dir is missing")

// mkdirParents creates missing parent directories with CreateParents, unlike
// Linux, which skips entries lacking parents, or else fails with
// errMissingParent. It records them until they receive directory entries of
// their own (see Parents).
func (u *Unpacker) mkdirParents(dir string) error {
	if dir == "." {
		return nil
	}
	if fi, err := u.root.Stat(dir); err == nil && fi.IsDir() {
		return nil
	}
	if !u.opts.CreateParents {
		return errMissingParent
	}
	if err := u.mkdirParents(path.Dir(dir)); err != nil {
		return err
	}
	if err := u.root.Mkdir(dir, 0o755); err != nil {
		return err
	}
	if u.parents == nil {
		u.parents = map[string]bool{}
	}
	u.parents[dir] = true
	return nil
}

// setDirAttrs sets directory attributes except mtime. Unless AsRoot,
// restrictive attributes are deferred so contents can be created.
func (u *Unpacker) setDirAttrs(p string, e *cpio.Entry) error {
	u.dirModes = slices.DeleteFunc(u.dirModes, func(d dirMode) bool { return d.path == p })
	if !u.opts.AsRoot && e.Mode&0o700 != 0o700 {
		u.dirModes = append(u.dirModes, dirMode{p, *e})
		return u.root.Chmod(p, 0o700)
	}
	return u.setAttrs(p, e, time.Time{})
}

// mtimeUnsupported recognizes denied or unsupported timestamp changes.
func mtimeUnsupported(err error) bool {
	return notPermitted(err, false) || errors.Is(err, syscall.EOPNOTSUPP)
}

// isDir returns whether the given path is a dir (and not a symlink).
func (u *Unpacker) isDir(p string) bool {
	fi, err := u.root.Lstat(p)
	return err == nil && fi.IsDir()
}

// PathMax is Linux's PATH_MAX, the maximum length of names, and symlink
// targets, including the terminating NUL.
const PathMax = 4096

// SkipReason returns why the entry is skipped when extracting, as Linux
// skips it (do_header(), see cpio.Entry.NameUnread), or can't apply it (of
// an empty name, unlike "." for the root), or else "".
func SkipReason(e *cpio.Entry) string {
	switch {
	case e.NameUnread && e.NameTooLong:
		return "a name longer than PATH_MAX"
	case e.NameUnread && e.Type() == cpio.TypeSymlink:
		return "a symlink target longer than PATH_MAX"
	case e.NameUnread && e.Size > 0:
		return "data, which entries of its type have none"
	case e.NameUnread, e.Name == "":
		return "an empty name"
	}
	return ""
}

func (u *Unpacker) entry(a *cpio.Archive, e *cpio.Entry) error {
	if reason := SkipReason(e); reason != "" {
		u.warn("skipping entry with "+reason+", as Linux does", "entry", Name(e.Name), "type", e.Type())
		// Of an empty name Linux reads, a hard link is still registered (by
		// maybe_link()), so that later links fail.
		if k, ok := HardLinkKey(e); ok && !e.NameUnread {
			if _, ok := u.links[k]; !ok {
				u.links[k] = ""
			}
		}
		return nil
	}
	p, err := u.resolve(e.Name)
	if errors.Is(err, errLookup) {
		u.warn("skipping entry of which the lookup of the path fails (through what isn't a dir, or a symlink loop), as Linux does", "entry", Name(e.Name))
		// Of which a hard link is still registered (by Linux's
		// maybe_link()), so that later links fail.
		if k, ok := HardLinkKey(e); ok {
			if _, ok := u.links[k]; !ok {
				u.links[k] = e.Name
			}
		}
		return nil
	} else if err != nil {
		return err
	}
	if p == "." {
		u.hasRoot = true
		if u.opts.RootEntry != nil {
			u.opts.RootEntry(e)
		}
	} else {
		if err := u.mkdirParents(path.Dir(p)); errors.Is(err, errMissingParent) {
			u.warn("skipping entry of which a parent dir is missing, as Linux does", "entry", Name(e.Name))
			// Of which a hard link is still registered (by maybe_link()),
			// so that later links fail.
			if k, ok := HardLinkKey(e); ok {
				if _, ok := u.links[k]; !ok {
					u.links[k] = e.Name
				}
			}
			return nil
		} else if err != nil {
			return err
		}
		u.cleanPath(p, e.Mode&cpio.ModeType)
		if !u.leadsTo(e.Name, p) {
			u.warn(lostWarning, "entry", Name(e.Name))
			// Of which a hard link is still registered (by maybe_link()),
			// and the mtime of a dir still set at the end (by dir_add()), of
			// whatever the name leads to then.
			if k, ok := HardLinkKey(e); ok {
				if _, ok := u.links[k]; !ok {
					u.links[k] = e.Name
				}
			}
			if e.Type() == cpio.TypeDir {
				u.dirTimes = append(u.dirTimes, dirTime{e.Name, time.Unix(e.Mtime, 0)})
			}
			return nil
		}
	}
	mtime := time.Unix(e.Mtime, 0)

	switch e.Type() {
	case cpio.TypeFile:
		return u.fileEntry(p, a, e)

	case cpio.TypeDir:
		if err := u.root.Mkdir(p, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		u.dirTimes = append(u.dirTimes, dirTime{e.Name, mtime})
		delete(u.parents, p)
		return u.setDirAttrs(p, e)

	case cpio.TypeSymlink:
		return u.symlinkEntry(p, a, e)

	case cpio.TypeChar, cpio.TypeBlock, cpio.TypeFIFO, cpio.TypeSocket:
		if u.maybeLink(p, e) != linkNone {
			return nil
		}
		if key, ok := HardLinkKey(e); ok {
			if d, ok := u.pending[key]; ok {
				// Of the node of an excluded first link, by this name.
				first := d.Entry
				first.Name = e.Name
				e, mtime = &first, time.Unix(first.Mtime, 0)
			}
		}
		major, minor := linuxDevNumbers(e.RdevMajor, e.RdevMinor)
		if (e.Type() == cpio.TypeChar || e.Type() == cpio.TypeBlock) && (major != e.RdevMajor || minor != e.RdevMinor) {
			u.warn("the device numbers of the entry are out of Linux's range (majors to 4095, minors to 1048575), and wrap, as Linux does", "entry", Name(e.Name), "rdev", fmt.Sprintf("%d:%d", e.RdevMajor, e.RdevMinor), "created", fmt.Sprintf("%d:%d", major, minor))
		}
		if err := u.root.Mknod(p, e.Mode, Mkdev(major, minor)); errors.Is(err, fs.ErrExist) {
			// A same-type node or non-empty directory remains. Linux still
			// applies ownership, mode and mtime.
			if !u.isDir(p) {
				return u.setAttrs(p, e, mtime)
			}
			if err := u.setDirAttrs(p, e); err != nil {
				return err
			}
			return u.root.Chtimes(p, mtime)
		} else if err != nil {
			if !notPermitted(err, false) {
				return err
			}
			// Later hard links of it can't be linked either.
			key := LinkKey{e.DevMajor, e.DevMinor, e.Inode, e.Mode & cpio.ModeType}
			if u.links[key] == p {
				delete(u.links, key)
			}
			return u.unextractable(e, "", err)
		}
		return u.setAttrs(p, e, mtime)
	}
	u.warn("skipping entry of unknown type", "name", Name(e.Name))
	return nil
}

// excluded applies what Linux applies of an excluded hard link to its
// selected links. Of a file, it's its data and attributes, of the file of
// the first selected link; before any, its data is kept for the first
// selected link without data, as when the data is of a later link, and not
// of the first. Of a special node, Linux applies the attributes of the first
// link only (maybe_link()), which are kept for the first selected link.
func (u *Unpacker) excluded(a *cpio.Archive, e *cpio.Entry) error {
	if SkipReason(e) != "" {
		return nil
	}
	key, ok := HardLinkKey(e)
	if !ok {
		return nil
	}
	old, ok := u.links[key]
	if !ok {
		if _, ok := u.pending[key]; e.Type() == cpio.TypeFile && e.Size > 0 || e.Type() != cpio.TypeFile && !ok {
			u.pending[key] = u.data(a, e)
		}
		return nil
	}
	if e.Type() != cpio.TypeFile || old == "" {
		return nil
	}
	p, err := u.resolve(old)
	if errors.Is(err, errLookup) {
		return nil
	} else if err != nil {
		return err
	}
	// Of what the first link was replaced by, Linux would fail to link to
	// anything but a file (see fileEntry).
	if fi, err := u.root.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	if e.Size > 0 {
		if err := u.root.WriteFile(p, u.data(a, e), fs.FileMode(e.Mode&0o777)); err != nil {
			return err
		}
	}
	return u.setAttrs(p, e, time.Unix(e.Mtime, 0))
}

// fileEntry applies a regular-file entry after entry has prepared p.
// A later hard link with no data keeps the shared contents, but still sets
// attributes. Linking can also expose a non-file that replaced the first name.
func (u *Unpacker) fileEntry(p string, a *cpio.Archive, e *cpio.Entry) error {
	perm := fs.FileMode(e.Mode & 0o777)
	mtime := time.Unix(e.Mtime, 0)
	result := u.maybeLink(p, e)
	if result == linkSkipped {
		return nil
	}
	if result == linkCreated {
		// The earlier hard link may have been replaced since, by
		// something Linux would open for writing too, which would block
		// for a FIFO, or write to a device.
		if fi, err := u.root.Stat(p); err == nil && fi.IsDir() {
			u.warn("skipping file in place of a dir, as Linux does", "entry", Name(e.Name))
			return nil
		} else if err == nil && !fi.Mode().IsRegular() {
			return u.unextractable(e, "", fmt.Errorf("it's a hard link of what's now a %s, not a file", FileTypeName(fi.Mode())))
		}
	}
	data := u.data(a, e)
	if key, ok := HardLinkKey(e); ok && result == linkNone && e.Size == 0 {
		if d, ok := u.pending[key]; ok {
			data = d
		}
	}
	if result != linkCreated || e.Size > 0 {
		if err := u.root.WriteFile(p, data, perm); errors.Is(err, syscall.EISDIR) {
			// A non-empty dir is in its place.
			u.warn("skipping file in place of a non-empty dir, as Linux does", "entry", Name(e.Name))
			return nil
		} else if err != nil {
			return err
		}
	}
	return u.setAttrs(p, e, mtime)
}

// symlinkEntry applies a symlink entry after entry has prepared p. It removes
// even a same-type destination, unlike regular files. When a non-empty dir
// prevents replacement, Linux still applies ownership and mtime to that dir.
func (u *Unpacker) symlinkEntry(p string, a *cpio.Archive, e *cpio.Entry) error {
	mtime := time.Unix(e.Mtime, 0)
	target, err := a.ReadAll(e)
	if err != nil {
		return err
	}
	u.cleanPath(p, 0)
	if !u.leadsTo(e.Name, p) {
		u.warn(lostWarning, "entry", Name(e.Name))
		return nil
	}
	// Targets end at the first NUL. PATH_MAX bytes leave no room for the
	// terminator. A directory blocking replacement still receives ownership
	// and mtime, even when the target is too long.
	target, _, _ = bytes.Cut(target, []byte{0})
	// What's left in place is a non-empty dir.
	_, err = u.root.Lstat(p)
	inPlace := err == nil
	switch {
	case len(target) >= PathMax:
		u.warn("skipping symlink with a target of PATH_MAX bytes, too long with its NUL, as Linux does", "entry", Name(e.Name))
		if !inPlace {
			return nil
		}
	case inPlace:
		u.warn("skipping symlink in place of a non-empty dir, as Linux does", "entry", Name(e.Name))
	case len(target) == 0:
		// Which Linux creates, unlike symlink(2).
		u.warn("not creating symlink with an empty target, which Linux creates, but a directory can't hold", "entry", Name(e.Name))
		if u.emptyLinks == nil {
			u.emptyLinks = map[string]bool{}
		}
		u.emptyLinks[p] = true
		return nil
	default:
		if err := u.root.Symlink(string(target), p); err != nil {
			return err
		}
	}
	if u.opts.AsRoot {
		if err := u.root.Lchown(p, int(e.UID), int(e.GID)); err != nil {
			if !notPermitted(err, true) {
				return err
			}
			if err := u.unextractable(e, owner(e), err); err != nil {
				return err
			}
		}
	}
	// The mtime of the symlink itself, as Linux sets it, which some
	// filesystems don't support.
	if err := u.root.Lchtimes(p, mtime); err != nil {
		if !mtimeUnsupported(err) {
			return err
		}
		return u.unextractable(e, "the mtime", err)
	}
	return nil
}

// setAttrs sets the ownership (if root), mode (including the setuid, setgid
// and sticky bits) and, unless zero, mtime of the given path.
func (u *Unpacker) setAttrs(p string, e *cpio.Entry, mtime time.Time) error {
	if err := u.setOwnerMode(p, e); err != nil {
		return err
	}
	if !mtime.IsZero() {
		return u.root.Chtimes(p, mtime)
	}
	return nil
}

// setOwnerMode sets the ownership (if root) and mode (including the setuid,
// setgid and sticky bits) of the given path.
func (u *Unpacker) setOwnerMode(p string, e *cpio.Entry) error {
	if u.opts.AsRoot {
		if err := u.root.Chown(p, int(e.UID), int(e.GID)); err != nil {
			if !notPermitted(err, true) {
				return err
			}
			if err := u.unextractable(e, owner(e), err); err != nil {
				return err
			}
		}
	}
	perm := fs.FileMode(e.Mode & 0o777)
	mode := perm
	if e.Mode&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if e.Mode&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if e.Mode&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	if err := u.root.Chmod(p, mode); err != nil {
		// Setting the setuid and setgid bits may not be permitted, e.g. for
		// groups the user isn't a member of.
		if mode == perm || !notPermitted(err, false) {
			return err
		}
		if err := u.unextractable(e, specialBits(e.Mode), err); err != nil {
			return err
		}
		if err := u.root.Chmod(p, perm); err != nil {
			return err
		}
	}
	return nil
}
