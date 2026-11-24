package sanitise

import "errors"

func isMP3(data []byte) bool {
	// ID3v2 tag at the start of the file.
	if len(data) >= 3 && data[0] == 'I' && data[1] == 'D' && data[2] == '3' {
		return true
	}
	// ID3v1 tag at the end of the file (128 bytes, magic "TAG").
	return len(data) >= 128 &&
		data[len(data)-128] == 'T' &&
		data[len(data)-127] == 'A' &&
		data[len(data)-126] == 'G'
}

// decodeSynchsafe converts a 4-byte ID3v2 synchsafe integer to a uint32.
// Each byte contributes 7 bits; the high bit of each byte is always zero.
func decodeSynchsafe(b []byte) uint32 {
	return uint32(b[0]&0x7F)<<21 | uint32(b[1]&0x7F)<<14 | uint32(b[2]&0x7F)<<7 | uint32(b[3]&0x7F)
}

// stripMP3 removes ID3v2 tags from the start and ID3v1 tags from the end of an
// MP3 file. The audio frame data between the tags is returned unchanged.
func stripMP3(data []byte) ([]byte, []string, error) {
	out := data
	var stripped []string

	// Strip ID3v2 from the start.
	if len(out) >= 10 && out[0] == 'I' && out[1] == 'D' && out[2] == '3' {
		if out[3] == 0xFF || out[4] == 0xFF {
			return nil, nil, errors.New("MP3: invalid ID3v2 version")
		}
		flags := out[5]
		tagBodySize := decodeSynchsafe(out[6:10])
		totalSize := 10 + int(tagBodySize)
		// ID3v2.4 may append a 10-byte footer (bit 4 of the flags byte).
		if out[3] == 4 && flags&0x10 != 0 {
			totalSize += 10
		}
		if totalSize > len(out) {
			return nil, nil, errors.New("MP3: ID3v2 tag extends beyond file")
		}
		out = out[totalSize:]
		stripped = append(stripped, "id3v2")
	}

	// Strip ID3v1 from the end (128 bytes starting with "TAG").
	if len(out) >= 128 && out[len(out)-128] == 'T' && out[len(out)-127] == 'A' && out[len(out)-126] == 'G' {
		out = out[:len(out)-128]
		stripped = append(stripped, "id3v1")
	}

	result := make([]byte, len(out))
	copy(result, out)
	return result, stripped, nil
}
