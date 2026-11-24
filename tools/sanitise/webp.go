package sanitise

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// VP8X flags (bits in the first byte of the VP8X chunk data, per the WebP spec).
const (
	vp8xFlagExif = 0x08 // bit 3: Exif metadata present
	vp8xFlagXMP  = 0x10 // bit 4: XMP metadata present
)

func isWebP(data []byte) bool {
	return len(data) >= 12 &&
		bytes.Equal(data[0:4], []byte("RIFF")) &&
		bytes.Equal(data[8:12], []byte("WEBP"))
}

// stripWebP removes EXIF and XMP metadata chunks from a WebP file and clears
// the corresponding VP8X flag bits. All other chunks are preserved unchanged.
// The RIFF file-size field is recalculated to match the new content.
func stripWebP(data []byte) ([]byte, []string, error) {
	if len(data) < 12 {
		return nil, nil, errors.New("not a valid WebP: too short")
	}
	if !bytes.Equal(data[0:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
		return nil, nil, errors.New("not a valid WebP: bad RIFF/WEBP header")
	}

	type riffChunk struct {
		fourcc string
		data   []byte
	}

	var chunks []riffChunk
	seen := map[string]bool{}
	var stripped []string

	pos := 12
	for pos+8 <= len(data) {
		fourcc := string(data[pos : pos+4])
		chunkSize := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		if chunkSize < 0 || pos+8+chunkSize > len(data) {
			return nil, nil, errors.New("WebP: chunk extends beyond file")
		}
		chunkData := data[pos+8 : pos+8+chunkSize]
		pos += 8 + chunkSize
		if chunkSize%2 != 0 {
			pos++ // skip padding byte
		}

		switch fourcc {
		case "EXIF":
			if !seen["exif"] {
				stripped = append(stripped, "exif")
				seen["exif"] = true
			}
		case "XMP ":
			if !seen["xmp"] {
				stripped = append(stripped, "xmp")
				seen["xmp"] = true
			}
		default:
			chunks = append(chunks, riffChunk{fourcc: fourcc, data: chunkData})
		}
	}

	// Clear VP8X flag bits for any stripped metadata types.
	if seen["exif"] || seen["xmp"] {
		for i, c := range chunks {
			if c.fourcc == "VP8X" && len(c.data) >= 1 {
				newData := make([]byte, len(c.data))
				copy(newData, c.data)
				if seen["exif"] {
					newData[0] &^= vp8xFlagExif
				}
				if seen["xmp"] {
					newData[0] &^= vp8xFlagXMP
				}
				chunks[i].data = newData
			}
		}
	}

	// Assemble the output RIFF file.
	out := &bytes.Buffer{}
	out.WriteString("RIFF")
	out.Write([]byte{0, 0, 0, 0}) // file size placeholder
	out.WriteString("WEBP")
	for _, c := range chunks {
		out.WriteString(c.fourcc)
		var sizeBuf [4]byte
		binary.LittleEndian.PutUint32(sizeBuf[:], uint32(len(c.data)))
		out.Write(sizeBuf[:])
		out.Write(c.data)
		if len(c.data)%2 != 0 {
			out.WriteByte(0) // padding
		}
	}

	result := out.Bytes()
	binary.LittleEndian.PutUint32(result[4:8], uint32(len(result)-8))
	return result, stripped, nil
}
