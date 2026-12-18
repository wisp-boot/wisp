// SPDX-License-Identifier: GPL-2.0-only

package initrd

// Reading an initramfs image back: the inverse of WriteCpio and of what
// "wisp build" puts around the archive. The builder never needs it; "wisp
// check" does, to say which entries of an image under /boot differ from what
// a build gives now.

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"

	"github.com/klauspost/compress/zstd"
)

// ErrForeign is what Split returns for an image whose main archive is packed
// in a format wisp does not write (gzip, xz, lz4, ...): another generator
// made it.
var ErrForeign = errors.New("initrd: packed by another generator")

// maxUnpacked bounds what Split unpacks. A newc size field ends at 4 GiB and
// no initramfs comes near that; an image that unpacks to more is not one.
const maxUnpacked = 4 << 30

var zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

// ReadCpio parses the newc archive at the start of b. It returns the entries
// in archive order and the length of the archive, trailer and its padding
// included. The entries' Data alias b. Every length in a header is checked
// against what b holds.
func ReadCpio(b []byte) ([]Entry, int, error) {
	var entries []Entry
	p := 0
	for {
		if len(b)-p < 110 {
			return nil, 0, fmt.Errorf("initrd: the archive ends inside a header (byte %d)", p)
		}
		h := b[p : p+110]
		if m := string(h[:6]); m != cpioMagic && m != "070702" {
			return nil, 0, fmt.Errorf("initrd: no newc header at byte %d", p)
		}
		field := func(i int) (int, bool) {
			v, err := strconv.ParseUint(string(h[6+8*i:14+8*i]), 16, 32)
			return int(v), err == nil
		}
		mode, ok1 := field(1)
		size, ok2 := field(6)
		nlen, ok3 := field(11)
		if !ok1 || !ok2 || !ok3 || nlen == 0 {
			return nil, 0, fmt.Errorf("initrd: malformed newc header at byte %d", p)
		}
		p += 110
		if len(b)-p < nlen {
			return nil, 0, fmt.Errorf("initrd: the archive ends inside a name (byte %d)", p)
		}
		name := string(bytes.TrimRight(b[p:p+nlen], "\x00"))
		p = (p + nlen + 3) &^ 3
		if name == trailer {
			if p > len(b) {
				p = len(b)
			}
			return entries, p, nil
		}
		if p > len(b) || len(b)-p < size {
			return nil, 0, fmt.Errorf("initrd: the archive ends inside %s", name)
		}
		entries = append(entries, Entry{Name: name, Mode: uint32(mode), Data: b[p : p+size]})
		p = (p + size + 3) &^ 3
	}
}

// Split takes an initramfs image apart the way the kernel reads it: any
// number of stored archives first (the early cpio with the CPU microcode),
// then the main archive, stored or zstd-compressed. It returns the bytes in
// front of the main archive exactly as the image has them, and the main
// archive unpacked. An image whose last part is packed in another format
// yields ErrForeign.
func Split(img []byte) (early, main []byte, err error) {
	if len(img) == 0 {
		return nil, nil, fmt.Errorf("initrd: the image is empty")
	}
	p := 0
	for {
		rest := img[p:]
		switch {
		case bytes.HasPrefix(rest, []byte("0707")):
			_, n, err := ReadCpio(rest)
			if err != nil {
				return nil, nil, err
			}
			next := p + n
			for next < len(img) && img[next] == 0 { // the padding between two archives
				next++
			}
			if next == len(img) {
				return img[:p], rest[:n], nil // the last archive is the main one, stored
			}
			p = next
		case bytes.HasPrefix(rest, zstdMagic):
			dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxUnpacked))
			if err != nil {
				return nil, nil, err
			}
			defer dec.Close()
			out, err := dec.DecodeAll(rest, nil)
			if err != nil {
				return nil, nil, fmt.Errorf("initrd: zstd: %w", err)
			}
			return img[:p], out, nil
		default:
			if name := packer(rest); name != "" {
				return nil, nil, fmt.Errorf("%w (%s)", ErrForeign, name)
			}
			return nil, nil, fmt.Errorf("initrd: neither an archive nor a compressed one at byte %d", p)
		}
	}
}

// packer names the compression format b starts with, of those the kernel
// unpacks and wisp does not write, or "".
func packer(b []byte) string {
	for _, f := range []struct {
		name  string
		magic []byte
	}{
		{"gzip", []byte{0x1f, 0x8b}},
		{"xz", []byte{0xfd, '7', 'z', 'X', 'Z', 0}},
		{"lz4", []byte{0x02, 0x21, 0x4c, 0x18}},
		{"lz4", []byte{0x04, 0x22, 0x4d, 0x18}},
		{"bzip2", []byte("BZh")},
		{"lzma", []byte{0x5d, 0x00, 0x00}},
		{"lzo", []byte{0x89, 'L', 'Z', 'O'}},
	} {
		if bytes.HasPrefix(b, f.magic) {
			return f.name
		}
	}
	return ""
}
