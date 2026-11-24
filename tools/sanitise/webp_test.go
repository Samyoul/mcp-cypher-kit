package sanitise

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// WebP test helpers

type webpChunk struct {
	fourcc string
	data   []byte
}

// buildWebP assembles a valid RIFF/WEBP file from the given chunks.
func buildWebP(chunks []webpChunk) []byte {
	var body []byte
	for _, c := range chunks {
		body = append(body, []byte(c.fourcc)...)
		var sz [4]byte
		binary.LittleEndian.PutUint32(sz[:], uint32(len(c.data)))
		body = append(body, sz[:]...)
		body = append(body, c.data...)
		if len(c.data)%2 != 0 {
			body = append(body, 0)
		}
	}
	var buf []byte
	buf = append(buf, []byte("RIFF")...)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(4+len(body))) // "WEBP" + body
	buf = append(buf, sz[:]...)
	buf = append(buf, []byte("WEBP")...)
	buf = append(buf, body...)
	return buf
}

// vp8xChunk builds a VP8X chunk with the given flags byte (10-byte payload).
func vp8xChunk(flags byte) webpChunk {
	data := make([]byte, 10)
	data[0] = flags
	// 100x100 canvas (canvas_width_minus_1 = 99 = 0x63, 24-bit LE)
	data[4], data[5], data[6] = 0x63, 0x00, 0x00
	data[7], data[8], data[9] = 0x63, 0x00, 0x00
	return webpChunk{"VP8X", data}
}

// vp8Chunk returns a minimal VP8 image data chunk (not valid VP8 but sufficient for tests).
func vp8Chunk() webpChunk {
	return webpChunk{"VP8 ", []byte{0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x01, 0x00}}
}

func webpExifChunk() webpChunk {
	return webpChunk{"EXIF", []byte("II\x2a\x00ExifExampleData")}
}

func webpXMPChunk() webpChunk {
	return webpChunk{"XMP ", []byte("<?xpacket begin=''>xmp data here<?xpacket end='r'?>")}
}

// WebP tests

func TestStripWebP_RemovesEXIF(t *testing.T) {
	input := buildWebP([]webpChunk{
		vp8xChunk(vp8xFlagExif),
		vp8Chunk(),
		webpExifChunk(),
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "webp" {
		t.Errorf("expected format webp, got %q", result.Format)
	}
	if !contains(result.Stripped, "exif") {
		t.Errorf("expected exif in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("ExifExampleData")) {
		t.Error("EXIF content still present in output")
	}
}

func TestStripWebP_RemovesXMP(t *testing.T) {
	input := buildWebP([]webpChunk{
		vp8xChunk(vp8xFlagXMP),
		vp8Chunk(),
		webpXMPChunk(),
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "xmp") {
		t.Errorf("expected xmp in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("xpacket")) {
		t.Error("XMP content still present in output")
	}
}

func TestStripWebP_ClearsVP8XFlagForEXIF(t *testing.T) {
	input := buildWebP([]webpChunk{
		vp8xChunk(vp8xFlagExif | 0x20), // Exif + Alpha flags set
		vp8Chunk(),
		webpExifChunk(),
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// VP8X chunk is at byte 12; its data starts at byte 20.
	// Flag byte is at offset 20 in the output.
	vp8xFlags := result.Data[20]
	if vp8xFlags&vp8xFlagExif != 0 {
		t.Errorf("VP8X Exif flag should be cleared, flags = 0x%02X", vp8xFlags)
	}
	if vp8xFlags&0x20 == 0 {
		t.Error("VP8X Alpha flag should be preserved")
	}
}

func TestStripWebP_ClearsVP8XFlagForXMP(t *testing.T) {
	input := buildWebP([]webpChunk{
		vp8xChunk(vp8xFlagXMP | vp8xFlagExif),
		vp8Chunk(),
		webpXMPChunk(),
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	vp8xFlags := result.Data[20]
	if vp8xFlags&vp8xFlagXMP != 0 {
		t.Errorf("VP8X XMP flag should be cleared, flags = 0x%02X", vp8xFlags)
	}
}

func TestStripWebP_RemovesBothMetadataTypes(t *testing.T) {
	input := buildWebP([]webpChunk{
		vp8xChunk(vp8xFlagExif | vp8xFlagXMP),
		vp8Chunk(),
		webpExifChunk(),
		webpXMPChunk(),
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "exif") || !contains(result.Stripped, "xmp") {
		t.Errorf("expected both exif and xmp stripped, got %v", result.Stripped)
	}
	vp8xFlags := result.Data[20]
	if vp8xFlags&(vp8xFlagExif|vp8xFlagXMP) != 0 {
		t.Errorf("VP8X Exif and XMP flags should both be cleared, flags = 0x%02X", vp8xFlags)
	}
}

func TestStripWebP_PreservesVP8Data(t *testing.T) {
	vp8 := vp8Chunk()
	input := buildWebP([]webpChunk{vp8})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Contains(result.Data, vp8.data) {
		t.Error("VP8 image data should be preserved in output")
	}
}

func TestStripWebP_NothingToStrip(t *testing.T) {
	input := buildWebP([]webpChunk{vp8Chunk()})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected nothing stripped, got %v", result.Stripped)
	}
}

func TestStripWebP_RecalculatesRIFFSize(t *testing.T) {
	input := buildWebP([]webpChunk{
		vp8xChunk(vp8xFlagExif),
		vp8Chunk(),
		webpExifChunk(),
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	storedSize := binary.LittleEndian.Uint32(result.Data[4:8])
	if int(storedSize) != len(result.Data)-8 {
		t.Errorf("RIFF size field %d does not match file length %d", storedSize, len(result.Data)-8)
	}
}

func TestStripWebP_InvalidInput(t *testing.T) {
	// Looks like WebP header but chunk extends beyond file.
	bad := []byte("RIFF\x0a\x00\x00\x00WEBPEXIF\xff\xff\xff\xff")
	_, err := Strip(bad)
	if err == nil {
		t.Error("expected error for truncated chunk")
	}
}
