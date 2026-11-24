package sanitise

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// PNG test helpers

func pngChunk(chunkType string, data []byte) []byte {
	buf := make([]byte, 8+len(data)+4)
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(data)))
	copy(buf[4:8], chunkType)
	copy(buf[8:], data)
	// CRC left as zero bytes -- Strip does not verify CRC.
	return buf
}

func buildPNG(chunks ...[]byte) []byte {
	out := append([]byte{}, pngSignature...)
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}

func ihdrChunk() []byte {
	data := make([]byte, 13)
	binary.BigEndian.PutUint32(data[0:4], 1) // width=1
	binary.BigEndian.PutUint32(data[4:8], 1) // height=1
	data[8] = 8                              // bit depth
	data[9] = 2                              // colour type: RGB
	return pngChunk("IHDR", data)
}

func idatChunk() []byte { return pngChunk("IDAT", []byte{0x00, 0xFF, 0x00, 0xFF}) }
func iendChunk() []byte { return pngChunk("IEND", nil) }

// PNG tests

func TestStripPNG_RemovesTextMetadata(t *testing.T) {
	input := buildPNG(
		ihdrChunk(),
		pngChunk("tEXt", []byte("Comment\x00hello")),
		idatChunk(),
		iendChunk(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "png" {
		t.Errorf("expected format png, got %q", result.Format)
	}
	if !contains(result.Stripped, "text-metadata") {
		t.Errorf("expected text-metadata in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("tEXt")) {
		t.Error("tEXt chunk still present in output")
	}
}

func TestStripPNG_RemovesTimestamp(t *testing.T) {
	input := buildPNG(
		ihdrChunk(),
		pngChunk("tIME", []byte{0x07, 0xE6, 0x0B, 0x18, 0x0C, 0x00, 0x00}),
		idatChunk(),
		iendChunk(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "timestamp") {
		t.Errorf("expected timestamp in stripped, got %v", result.Stripped)
	}
}

func TestStripPNG_RemovesEXIF(t *testing.T) {
	input := buildPNG(
		ihdrChunk(),
		pngChunk("eXIf", []byte("Exif\x00\x00fake")),
		idatChunk(),
		iendChunk(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "exif") {
		t.Errorf("expected exif in stripped, got %v", result.Stripped)
	}
}

func TestStripPNG_PreservesMandatoryChunks(t *testing.T) {
	input := buildPNG(
		ihdrChunk(),
		pngChunk("tEXt", []byte("Comment\x00hello")),
		idatChunk(),
		iendChunk(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Contains(result.Data, []byte("IHDR")) {
		t.Error("IHDR chunk should be preserved")
	}
	if !bytes.Contains(result.Data, []byte("IDAT")) {
		t.Error("IDAT chunk should be preserved")
	}
	if !bytes.Contains(result.Data, []byte("IEND")) {
		t.Error("IEND chunk should be preserved")
	}
}

func TestStripPNG_DeduplicatesStrippedLabels(t *testing.T) {
	input := buildPNG(
		ihdrChunk(),
		pngChunk("tEXt", []byte("Comment\x00one")),
		pngChunk("iTXt", []byte("Description\x00\x00\x00\x00\x00two")),
		idatChunk(),
		iendChunk(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	count := 0
	for _, s := range result.Stripped {
		if s == "text-metadata" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected text-metadata to appear once in stripped list, got %d", count)
	}
}

func TestStripPNG_InvalidInput(t *testing.T) {
	_, err := Strip([]byte{0x89, 0x50, 0x4E, 0x47}) // truncated signature
	if err == nil {
		t.Error("expected error for invalid PNG input")
	}
}
