package sanitise

import (
	"encoding/binary"
	"errors"
)

func isMP4(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	t := string(data[4:8])
	return t == "ftyp" || t == "moov" || t == "mdat" || t == "free" || t == "wide" || t == "skip"
}

// mp4Box represents a parsed atom/box in an MP4 file.
type mp4Box struct {
	offset  int    // start of the atom in data (absolute)
	size    int    // total atom size including header
	hdrSize int    // 8 for normal atoms, 16 for extended-size atoms
	typ     string // 4-character FourCC
}

// parseBoxes parses the sequence of atoms in data[start:end] and returns
// their descriptors with absolute offsets into data.
func parseBoxes(data []byte, start, end int) ([]mp4Box, error) {
	var boxes []mp4Box
	pos := start
	for pos < end {
		if pos+8 > end {
			break // trailing bytes shorter than a box header; ignore
		}
		rawSize := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		typ := string(data[pos+4 : pos+8])

		var size, hdrSize int
		switch rawSize {
		case 0:
			// Atom extends to end of container.
			size = end - pos
			hdrSize = 8
		case 1:
			// Extended 64-bit size follows the type field.
			if pos+16 > end {
				return nil, errors.New("MP4: extended-size box truncated")
			}
			size64 := binary.BigEndian.Uint64(data[pos+8 : pos+16])
			if size64 > uint64(end-pos) {
				return nil, errors.New("MP4: box size extends beyond data")
			}
			size = int(size64)
			hdrSize = 16
		default:
			if rawSize < 8 {
				return nil, errors.New("MP4: invalid box size")
			}
			size = rawSize
			hdrSize = 8
		}

		if pos+size > end {
			return nil, errors.New("MP4: box extends beyond data")
		}
		boxes = append(boxes, mp4Box{offset: pos, size: size, hdrSize: hdrSize, typ: typ})
		pos += size
	}
	return boxes, nil
}

// zeroBox converts an atom to a "free" atom by renaming its type and zeroing
// its payload. The size field is left unchanged so no offsets need updating.
func zeroBox(out []byte, b mp4Box) {
	copy(out[b.offset+4:b.offset+8], "free")
	for i := b.offset + 8; i < b.offset+b.size; i++ {
		out[i] = 0
	}
}

// zeroTimeFields zeros the creation_time and modification_time fields in an
// mvhd or tkhd atom and returns true if at least one field was non-zero.
// Version 0 atoms store times as uint32; version 1 as uint64.
func zeroTimeFields(out []byte, b mp4Box) bool {
	p := b.offset + b.hdrSize
	if p+4 > len(out) {
		return false
	}
	version := out[p]
	p += 4 // skip version(1) + flags(3)

	var fieldBytes int
	if version == 0 {
		fieldBytes = 8 // creation_time(4) + modification_time(4)
	} else {
		fieldBytes = 16 // creation_time(8) + modification_time(8)
	}
	if p+fieldBytes > len(out) {
		return false
	}
	wasSet := false
	for i := p; i < p+fieldBytes; i++ {
		if out[i] != 0 {
			wasSet = true
		}
		out[i] = 0
	}
	return wasSet
}

// stripMP4 removes privacy-sensitive metadata from MP4 and MOV files.
// It converts udta (user data) and meta (iTunes tags) atoms inside moov to
// free atoms, zeroing their content, and clears creation/modification timestamps
// from mvhd (movie header) and tkhd (track header) atoms.
// No re-encoding or offset recalculation is required.
func stripMP4(data []byte) ([]byte, []string, error) {
	if len(data) < 8 {
		return nil, nil, errors.New("not a valid MP4: too short")
	}

	topBoxes, err := parseBoxes(data, 0, len(data))
	if err != nil {
		return nil, nil, err
	}

	out := make([]byte, len(data))
	copy(out, data)

	seen := map[string]bool{}
	var stripped []string
	addLabel := func(label string) {
		if !seen[label] {
			stripped = append(stripped, label)
			seen[label] = true
		}
	}

	for _, top := range topBoxes {
		if top.typ != "moov" {
			continue
		}

		moovBoxes, err := parseBoxes(data, top.offset+top.hdrSize, top.offset+top.size)
		if err != nil {
			return nil, nil, err
		}

		for _, mb := range moovBoxes {
			switch mb.typ {
			case "udta":
				zeroBox(out, mb)
				addLabel("udta")
			case "meta":
				zeroBox(out, mb)
				addLabel("meta")
			case "mvhd":
				if zeroTimeFields(out, mb) {
					addLabel("timestamps")
				}
			case "trak":
				trakBoxes, err := parseBoxes(data, mb.offset+mb.hdrSize, mb.offset+mb.size)
				if err != nil {
					return nil, nil, err
				}
				for _, tb := range trakBoxes {
					if tb.typ == "tkhd" {
						if zeroTimeFields(out, tb) {
							addLabel("timestamps")
						}
					}
				}
			}
		}
	}

	return out, stripped, nil
}
