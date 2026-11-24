package sanitise

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// tiffTypeSizes maps TIFF type codes to their per-element byte size.
// Index 0 is unused; types 1-12 follow the TIFF 6.0 specification.
var tiffTypeSizes = []uint32{0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8}

// tiffMetaTags maps TIFF tag numbers to metadata labels for stripping.
var tiffMetaTags = map[uint16]string{
	270:   "description", // ImageDescription
	271:   "device-info", // Make
	272:   "device-info", // Model
	305:   "software",    // Software
	306:   "timestamp",   // DateTime
	315:   "author",      // Artist
	316:   "device-info", // HostComputer
	700:   "xmp",         // XMP packet
	33432: "copyright",   // Copyright
	33723: "iptc",        // IPTC-NAA
	34665: "exif",        // ExifIFD sub-IFD pointer
	34853: "gps",         // GPS IFD sub-IFD pointer
	40965: "exif",        // Interoperability IFD pointer
}

func isTIFF(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return (data[0] == 0x49 && data[1] == 0x49 && data[2] == 0x2A && data[3] == 0x00) ||
		(data[0] == 0x4D && data[1] == 0x4D && data[2] == 0x00 && data[3] == 0x2A)
}

// stripTIFF removes metadata IFD entries from a TIFF file.
// The image data is never re-encoded; the IFD is rewritten in place with
// metadata entries removed and their external data blobs zeroed.
func stripTIFF(data []byte) ([]byte, []string, error) {
	if len(data) < 8 {
		return nil, nil, errors.New("not a valid TIFF: too short")
	}

	var order binary.ByteOrder
	switch {
	case data[0] == 0x49 && data[1] == 0x49:
		order = binary.LittleEndian
	case data[0] == 0x4D && data[1] == 0x4D:
		order = binary.BigEndian
	default:
		return nil, nil, errors.New("not a valid TIFF: invalid byte order marker")
	}

	if order.Uint16(data[2:4]) != 42 {
		return nil, nil, fmt.Errorf("not a valid TIFF: bad magic number")
	}

	ifdOffset := int(order.Uint32(data[4:8]))
	if ifdOffset+2 > len(data) {
		return nil, nil, errors.New("TIFF: IFD offset out of bounds")
	}

	entryCount := int(order.Uint16(data[ifdOffset : ifdOffset+2]))
	if ifdOffset+2+entryCount*12+4 > len(data) {
		return nil, nil, errors.New("TIFF: IFD truncated")
	}

	type ifdEntry struct {
		tag   uint16
		typ   uint16
		count uint32
		start int // position of the 12-byte entry in data
	}

	entries := make([]ifdEntry, entryCount)
	for i := range entries {
		p := ifdOffset + 2 + i*12
		entries[i] = ifdEntry{
			tag:   order.Uint16(data[p:]),
			typ:   order.Uint16(data[p+2:]),
			count: order.Uint32(data[p+4:]),
			start: p,
		}
	}

	// entryDataSize returns the total byte size of an entry's data.
	// Returns 0 for unknown types or when count overflows.
	entryDataSize := func(e ifdEntry) uint32 {
		if int(e.typ) == 0 || int(e.typ) >= len(tiffTypeSizes) {
			return 0
		}
		sz := tiffTypeSizes[e.typ]
		if sz == 0 || e.count > 0x7FFFFFFF/sz {
			return 0
		}
		return e.count * sz
	}

	// isInline reports whether the value fits in the 4-byte IFD value field.
	isInline := func(e ifdEntry) bool { return entryDataSize(e) <= 4 }

	out := make([]byte, len(data))
	copy(out, data)

	seen := map[string]bool{}
	var stripped []string
	var keep []ifdEntry

	for _, e := range entries {
		label, isMeta := tiffMetaTags[e.tag]
		if isMeta {
			if !seen[label] {
				stripped = append(stripped, label)
				seen[label] = true
			}
			// Zero external data so it cannot be recovered from the file bytes.
			if !isInline(e) {
				extOffset := int(order.Uint32(data[e.start+8:]))
				extSize := int(entryDataSize(e))
				if extOffset > 0 && extSize > 0 && extOffset+extSize <= len(out) {
					for i := extOffset; i < extOffset+extSize; i++ {
						out[i] = 0
					}
				}
			}
		} else {
			keep = append(keep, e)
		}
	}

	// Rewrite the IFD in place: new count + kept entries + next-IFD=0 + zeroed gap.
	writePos := ifdOffset
	if order == binary.LittleEndian {
		binary.LittleEndian.PutUint16(out[writePos:], uint16(len(keep)))
	} else {
		binary.BigEndian.PutUint16(out[writePos:], uint16(len(keep)))
	}
	writePos += 2

	for _, e := range keep {
		copy(out[writePos:writePos+12], data[e.start:e.start+12])
		writePos += 12
	}

	// Next-IFD pointer = 0 (single-IFD output).
	out[writePos] = 0
	out[writePos+1] = 0
	out[writePos+2] = 0
	out[writePos+3] = 0
	writePos += 4

	// Zero the gap left by removed entries.
	gap := (entryCount - len(keep)) * 12
	for i := 0; i < gap; i++ {
		out[writePos+i] = 0
	}

	return out, stripped, nil
}
