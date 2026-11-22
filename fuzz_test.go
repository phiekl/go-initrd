// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"io"
	"testing"

	"pxy.se/go/initrd/cpio"
)

// The inputs are kept small, as compressed data may expand a lot.
const maxFuzzSize = 1 << 14

// FuzzRead checks that reading any data, and the data of its entries, ends
// without a panic.
func FuzzRead(f *testing.F) {
	arc := archive(f, "init", "#!/bin/sh\n", "etc/os-release", "ID=x\nVERSION_ID=1\n")
	f.Add(arc)
	for _, c := range Compressions() {
		f.Add(append(append([]byte{}, arc...), compressed(f, c, arc)...))
	}
	f.Add(rawArchive(f,
		fullEntry{cpio.Entry{Name: "f", Mode: 0o100444, Nlink: 2, Inode: 9}, ""},
		fullEntry{cpio.Entry{Name: "g", Mode: 0o100444, Nlink: 2, Inode: 9}, "linked"},
	))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFuzzSize {
			return
		}
		i, err := read(data)
		if err != nil {
			return
		}
		for _, a := range i.Archives() {
			for _, e := range a.Entries {
				_, _ = io.Copy(io.Discard, a.CheckedData(&e))
			}
		}
	})
}
