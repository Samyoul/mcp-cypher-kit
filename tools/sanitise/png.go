package sanitise

import (
	"bytes"
	"errors"
	"fmt"
)

var pngSignature = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}

// pngStripChunks maps PNG chunk types to their human-readable metadata label.
var pngStripChunks = map[string]string{
	"tEXt": "text-metadata",
	"iTXt": "text-metadata",
	"zTXt": "text-metadata",
	"tIME": "timestamp",
	"eXIf": "exif",
}

func isPNG(data []byte) bool {
	return len(data) >= 8 && bytes.Equal(data[:8], pngSignature)
}

// stripPNG parses PNG chunks and removes metadata chunks. Mandatory chunks
// (IHDR, IDAT, IEND) and rendering-critical chunks are always preserved.
func stripPNG(data []byte) ([]byte, []string, error) {
	if len(data) < 8 || !bytes.Equal(data[:8], pngSignature) {
		return nil, nil, errors.New("not a valid PNG: missing signature")
	}

	out := bytes.NewBuffer(make([]byte, 0, len(data)))
	out.Write(pngSignature)

	seen := map[string]bool{}
	var stripped []string
	pos := 8

	for pos < len(data) {
		if pos+12 > len(data) {
			return nil, nil, errors.New("truncated PNG: incomplete chunk header")
		}

		dataLen := int(data[pos])<<24 | int(data[pos+1])<<16 | int(data[pos+2])<<8 | int(data[pos+3])
		chunkType := string(data[pos+4 : pos+8])
		chunkTotal := 4 + 4 + dataLen + 4 // length + type + data + CRC

		if pos+chunkTotal > len(data) {
			return nil, nil, fmt.Errorf("truncated PNG chunk %q", chunkType)
		}

		if label, strip := pngStripChunks[chunkType]; strip {
			if !seen[label] {
				stripped = append(stripped, label)
				seen[label] = true
			}
		} else {
			out.Write(data[pos : pos+chunkTotal])
		}

		pos += chunkTotal

		if chunkType == "IEND" {
			break
		}
	}

	return out.Bytes(), stripped, nil
}
