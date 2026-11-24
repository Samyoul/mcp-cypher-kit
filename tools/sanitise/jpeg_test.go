package sanitise

import (
	"bytes"
	"testing"
)

// JPEG test helpers

func jpegSegment(marker byte, payload []byte) []byte {
	length := uint16(2 + len(payload))
	seg := []byte{0xFF, marker, byte(length >> 8), byte(length)}
	return append(seg, payload...)
}

func buildJPEG(segments ...[]byte) []byte {
	out := []byte{0xFF, 0xD8} // SOI
	for _, s := range segments {
		out = append(out, s...)
	}
	return append(out, 0xFF, 0xD9) // EOI
}

func exifPayload() []byte  { return []byte("Exif\x00\x00fake-exif-data") }
func xmpPayload() []byte {
	return append([]byte("http://ns.adobe.com/xap/1.0/\x00"), []byte("<xmpmeta/>")...)
}
func iptcPayload() []byte    { return []byte("fake-iptc-data") }
func commentPayload() []byte { return []byte("Created with ExampleTool 1.0") }
func app0Payload() []byte    { return []byte("JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00") }

func sosSegment() []byte {
	header := jpegSegment(0xDA, []byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00})
	return append(header, []byte{0xAB, 0xCD, 0xEF}...) // fake entropy data
}

// JPEG tests

func TestStripJPEG_RemovesEXIF(t *testing.T) {
	input := buildJPEG(
		jpegSegment(0xE0, app0Payload()),
		jpegSegment(0xE1, exifPayload()),
		sosSegment(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "jpeg" {
		t.Errorf("expected format jpeg, got %q", result.Format)
	}
	if !contains(result.Stripped, "exif") {
		t.Errorf("expected exif in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, exifPayload()) {
		t.Error("EXIF payload still present in output")
	}
}

func TestStripJPEG_RemovesXMP(t *testing.T) {
	input := buildJPEG(
		jpegSegment(0xE1, xmpPayload()),
		sosSegment(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "xmp") {
		t.Errorf("expected xmp in stripped, got %v", result.Stripped)
	}
}

func TestStripJPEG_RemovesIPTC(t *testing.T) {
	input := buildJPEG(
		jpegSegment(0xED, iptcPayload()),
		sosSegment(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "iptc") {
		t.Errorf("expected iptc in stripped, got %v", result.Stripped)
	}
}

func TestStripJPEG_RemovesComment(t *testing.T) {
	input := buildJPEG(
		jpegSegment(0xFE, commentPayload()),
		sosSegment(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "comment") {
		t.Errorf("expected comment in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, commentPayload()) {
		t.Error("comment still present in output")
	}
}

func TestStripJPEG_PreservesNonMetadataSegments(t *testing.T) {
	input := buildJPEG(
		jpegSegment(0xE0, app0Payload()),
		jpegSegment(0xE1, exifPayload()),
		sosSegment(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Contains(result.Data, app0Payload()) {
		t.Error("APP0 (JFIF) should be preserved")
	}
}

func TestStripJPEG_NothingToStrip(t *testing.T) {
	input := buildJPEG(
		jpegSegment(0xE0, app0Payload()),
		sosSegment(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected no stripped items, got %v", result.Stripped)
	}
}

func TestStripJPEG_DeduplicatesStrippedLabels(t *testing.T) {
	input := buildJPEG(
		jpegSegment(0xFE, []byte("comment one")),
		jpegSegment(0xFE, []byte("comment two")),
		sosSegment(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	count := 0
	for _, s := range result.Stripped {
		if s == "comment" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected comment to appear once in stripped list, got %d", count)
	}
}

func TestStripJPEG_InvalidInput(t *testing.T) {
	_, err := Strip([]byte{0xFF, 0x00, 0x01})
	if err == nil {
		t.Error("expected error for invalid JPEG input")
	}
}
