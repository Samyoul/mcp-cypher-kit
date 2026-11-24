package sanitise

import (
	"bytes"
	"errors"
	"fmt"
)

func isJPEG(data []byte) bool {
	return len(data) >= 2 && data[0] == 0xFF && data[1] == 0xD8
}

// stripJPEG parses JPEG segments and removes metadata segments. It never
// re-encodes the image data so quality is preserved exactly.
//
// Stripped:
//   - APP1 (0xFFE1) containing EXIF or XMP
//   - APP13 (0xFFED) containing IPTC/Photoshop data
//   - COM (0xFFFE) comment segments
//
// Everything from SOS (start of scan) onwards is copied unchanged so the
// entropy-coded image data is never touched.
func stripJPEG(data []byte) ([]byte, []string, error) {
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xD8 {
		return nil, nil, errors.New("not a valid JPEG: missing SOI marker")
	}

	out := bytes.NewBuffer(make([]byte, 0, len(data)))
	out.Write([]byte{0xFF, 0xD8}) // SOI

	seen := map[string]bool{}
	var stripped []string
	pos := 2

	for pos < len(data) {
		if pos+2 > len(data) {
			break
		}
		if data[pos] != 0xFF {
			return nil, nil, fmt.Errorf("expected 0xFF at byte %d, got 0x%02X", pos, data[pos])
		}

		// Skip 0xFF fill bytes that precede the actual marker byte.
		for pos+1 < len(data) && data[pos+1] == 0xFF {
			pos++
		}

		marker := data[pos+1]
		pos += 2

		// EOI: end of image -- write and append any trailing data.
		if marker == 0xD9 {
			out.Write([]byte{0xFF, 0xD9})
			if pos < len(data) {
				out.Write(data[pos:])
			}
			return out.Bytes(), stripped, nil
		}

		// Standalone markers (RST0-RST7, SOI, TEM) have no length field.
		if (marker >= 0xD0 && marker <= 0xD8) || marker == 0x01 {
			out.Write([]byte{0xFF, marker})
			continue
		}

		// All other markers carry a 2-byte length field (length includes itself).
		if pos+2 > len(data) {
			return nil, nil, errors.New("truncated JPEG: missing segment length")
		}
		segLen := int(data[pos])<<8 | int(data[pos+1])
		if segLen < 2 || pos+segLen > len(data) {
			return nil, nil, fmt.Errorf("invalid segment length %d at byte %d", segLen, pos)
		}

		// payload is the segment content after the 2-byte length field.
		payload := data[pos+2 : pos+segLen]
		segStart := pos
		pos += segLen

		// SOS: write the header then copy the rest of the file unchanged
		// (entropy-coded data cannot be scanned for markers normally).
		if marker == 0xDA {
			out.Write([]byte{0xFF, 0xDA})
			out.Write(data[segStart:pos])
			out.Write(data[pos:])
			return out.Bytes(), stripped, nil
		}

		label, strip := jpegSegmentLabel(marker, payload)
		if strip {
			if label != "" && !seen[label] {
				stripped = append(stripped, label)
				seen[label] = true
			}
		} else {
			out.Write([]byte{0xFF, marker})
			out.Write(data[segStart:pos])
		}
	}

	return out.Bytes(), stripped, nil
}

// jpegSegmentLabel returns a human-readable label and whether to strip the segment.
func jpegSegmentLabel(marker byte, payload []byte) (label string, strip bool) {
	switch marker {
	case 0xE1: // APP1: EXIF or XMP
		if len(payload) >= 6 && string(payload[:6]) == "Exif\x00\x00" {
			return "exif", true
		}
		const xmpNS = "http://ns.adobe.com/xap/1.0/\x00"
		if len(payload) >= len(xmpNS) && string(payload[:len(xmpNS)]) == xmpNS {
			return "xmp", true
		}
		return "", false
	case 0xED: // APP13: IPTC / Photoshop
		return "iptc", true
	case 0xFE: // COM: comment
		return "comment", true
	default:
		return "", false
	}
}
