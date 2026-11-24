package sanitise

import (
	"bytes"
	"errors"
	"fmt"
)

func isGIF(data []byte) bool {
	return len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a")))
}

// stripGIF parses GIF blocks and removes Comment Extension blocks (0x21 0xFE).
// All other blocks -- Image Descriptors, Graphic Control Extensions, Application
// Extensions (e.g. Netscape looping), and Plain Text Extensions -- are copied
// unchanged so animation and rendering are unaffected.
func stripGIF(data []byte) ([]byte, []string, error) {
	if len(data) < 13 {
		return nil, nil, errors.New("not a valid GIF: too short")
	}
	if !isGIF(data) {
		return nil, nil, errors.New("not a valid GIF: missing header")
	}

	out := bytes.NewBuffer(make([]byte, 0, len(data)))

	// Header (6) + Logical Screen Descriptor (7).
	out.Write(data[:13])
	pos := 13

	// Global Color Table: present when bit 7 of the packed byte (offset 10) is set.
	if data[10]&0x80 != 0 {
		size := 3 * (1 << ((int(data[10])&0x07)+1))
		if pos+size > len(data) {
			return nil, nil, errors.New("truncated GIF: global colour table")
		}
		out.Write(data[pos : pos+size])
		pos += size
	}

	var stripped []string
	commentSeen := false

	for pos < len(data) {
		if pos >= len(data) {
			break
		}
		introducer := data[pos]
		pos++

		switch introducer {
		case 0x3B: // Trailer -- end of GIF.
			out.WriteByte(0x3B)
			return out.Bytes(), stripped, nil

		case 0x2C: // Image Descriptor.
			if pos+9 > len(data) {
				return nil, nil, errors.New("truncated GIF: image descriptor")
			}
			out.WriteByte(0x2C)
			packed := data[pos+8]
			out.Write(data[pos : pos+9])
			pos += 9

			// Local Color Table.
			if packed&0x80 != 0 {
				size := 3 * (1 << ((int(packed)&0x07)+1))
				if pos+size > len(data) {
					return nil, nil, errors.New("truncated GIF: local colour table")
				}
				out.Write(data[pos : pos+size])
				pos += size
			}

			// LZW minimum code size + sub-blocks.
			if pos >= len(data) {
				return nil, nil, errors.New("truncated GIF: missing LZW minimum code size")
			}
			out.WriteByte(data[pos])
			pos++
			pos = copySubBlocks(out, data, pos)

		case 0x21: // Extension Introducer.
			if pos >= len(data) {
				return nil, nil, errors.New("truncated GIF: missing extension label")
			}
			label := data[pos]
			pos++

			if label == 0xFE { // Comment Extension.
				pos = skipSubBlocks(data, pos)
				if !commentSeen {
					stripped = append(stripped, "comment")
					commentSeen = true
				}
			} else {
				// All other extensions are copied intact.
				out.WriteByte(0x21)
				out.WriteByte(label)
				pos = copySubBlocks(out, data, pos)
			}

		default:
			return nil, nil, fmt.Errorf("unexpected GIF block introducer 0x%02X at byte %d", introducer, pos-1)
		}
	}

	return out.Bytes(), stripped, nil
}

// copySubBlocks copies a GIF sub-block sequence (size-prefixed chunks terminated
// by a zero-size block) from data[pos:] into out, returning the new position.
func copySubBlocks(out *bytes.Buffer, data []byte, pos int) int {
	for {
		if pos >= len(data) {
			return pos
		}
		size := int(data[pos])
		out.WriteByte(data[pos])
		pos++
		if size == 0 {
			break
		}
		if pos+size > len(data) {
			return pos
		}
		out.Write(data[pos : pos+size])
		pos += size
	}
	return pos
}

// skipSubBlocks advances past a GIF sub-block sequence without copying it.
func skipSubBlocks(data []byte, pos int) int {
	for {
		if pos >= len(data) {
			return pos
		}
		size := int(data[pos])
		pos++
		if size == 0 {
			break
		}
		pos += size
	}
	return pos
}
