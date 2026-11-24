package sanitise

import (
	"bytes"
	"testing"
)

// GIF test helpers

// gifSubBlocks encodes a string as a GIF sub-block sequence.
func gifSubBlocks(content []byte) []byte {
	var out []byte
	for len(content) > 0 {
		n := len(content)
		if n > 255 {
			n = 255
		}
		out = append(out, byte(n))
		out = append(out, content[:n]...)
		content = content[n:]
	}
	out = append(out, 0x00) // terminator
	return out
}

func gifCommentExt(comment string) []byte {
	var out []byte
	out = append(out, 0x21, 0xFE)
	out = append(out, gifSubBlocks([]byte(comment))...)
	return out
}

func gifGraphicControlExt() []byte {
	// Standard Graphic Control Extension: introducer(1) + label(1) +
	// sub-block size=4(1) + packed/delay_lo/delay_hi/transparent(4) + terminator(1) = 8 bytes.
	return []byte{0x21, 0xF9, 0x04, 0x00, 0x0A, 0x00, 0x00, 0x00}
}

func gifNetscapeExt() []byte {
	// Netscape Application Extension (loop count).
	out := []byte{0x21, 0xFF, 0x0B}
	out = append(out, []byte("NETSCAPE2.0")...)
	out = append(out, gifSubBlocks([]byte{0x01, 0x00, 0x00})...)
	return out
}

// gifImage builds a minimal GIF image block (1x1, no local colour table).
func gifImage() []byte {
	// Image Descriptor: 0x2C + left(2) + top(2) + width(2) + height(2) + packed(1)
	img := []byte{0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00}
	// LZW minimum code size = 2, then one sub-block with minimal LZW data, then terminator.
	img = append(img, 0x02)
	img = append(img, gifSubBlocks([]byte{0x4C, 0x01})...)
	return img
}

// buildGIF assembles a valid GIF89a file from the provided body blocks.
// The global colour table has 4 entries (minimum).
func buildGIF(blocks ...[]byte) []byte {
	// Header
	out := []byte("GIF89a")
	// Logical Screen Descriptor: 1x1, global colour table flag set, size=0 (2 entries)
	// packed byte: 1_000_000 = 0x80 | size bits (0 = 2^1 = 2 entries)
	out = append(out, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00)
	// Global Colour Table: 2 entries * 3 bytes = 6 bytes
	out = append(out, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00)
	for _, b := range blocks {
		out = append(out, b...)
	}
	out = append(out, 0x3B) // Trailer
	return out
}

// GIF tests

func TestStripGIF_RemovesComment(t *testing.T) {
	input := buildGIF(
		gifCommentExt("Made with ExampleTool 1.0"),
		gifImage(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "gif" {
		t.Errorf("expected format gif, got %q", result.Format)
	}
	if !contains(result.Stripped, "comment") {
		t.Errorf("expected comment in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("ExampleTool")) {
		t.Error("comment content still present in output")
	}
}

func TestStripGIF_PreservesGraphicControlExtension(t *testing.T) {
	input := buildGIF(
		gifGraphicControlExt(),
		gifImage(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Graphic Control Extension block (0x21 0xF9) must be preserved.
	if !bytes.Contains(result.Data, []byte{0x21, 0xF9}) {
		t.Error("Graphic Control Extension should be preserved")
	}
}

func TestStripGIF_PreservesNetscapeExtension(t *testing.T) {
	input := buildGIF(
		gifNetscapeExt(),
		gifImage(),
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Contains(result.Data, []byte("NETSCAPE2.0")) {
		t.Error("Netscape Application Extension should be preserved")
	}
}

func TestStripGIF_NothingToStrip(t *testing.T) {
	input := buildGIF(gifImage())
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected no stripped items, got %v", result.Stripped)
	}
}

func TestStripGIF_DeduplicatesStrippedLabels(t *testing.T) {
	input := buildGIF(
		gifCommentExt("comment one"),
		gifCommentExt("comment two"),
		gifImage(),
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
		t.Errorf("expected comment to appear once in stripped, got %d", count)
	}
}

func TestStripGIF_InvalidInput(t *testing.T) {
	_, err := Strip([]byte("GIF89a"))
	if err == nil {
		t.Error("expected error for truncated GIF")
	}
}
