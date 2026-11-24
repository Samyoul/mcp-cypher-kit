package stego

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

// buildPNG returns a solid-colour PNG image of given dimensions.
func buildPNG(w, h int, c color.NRGBA) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.SetNRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestEmbedExtract_RoundTrip(t *testing.T) {
	carrier := buildPNG(100, 100, color.NRGBA{R: 128, G: 128, B: 128, A: 255})
	msg := []byte("hello steganography")

	result, err := Embed(carrier, msg)
	if err != nil {
		t.Fatalf("Embed: unexpected error: %v", err)
	}
	if result.Format != "png" {
		t.Errorf("expected format png, got %q", result.Format)
	}
	if result.MessageBytes != len(msg) {
		t.Errorf("expected message_bytes %d, got %d", len(msg), result.MessageBytes)
	}

	ex, err := Extract(result.Data)
	if err != nil {
		t.Fatalf("Extract: unexpected error: %v", err)
	}
	if !bytes.Equal(ex.Message, msg) {
		t.Errorf("extracted %q, want %q", ex.Message, msg)
	}
}

func TestEmbedExtract_BinaryMessage(t *testing.T) {
	carrier := buildPNG(200, 200, color.NRGBA{R: 0xAB, G: 0xCD, B: 0xEF, A: 0xFF})
	// All byte values including zeros and 0xFF.
	msg := make([]byte, 256)
	for i := range msg {
		msg[i] = byte(i)
	}

	result, err := Embed(carrier, msg)
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	ex, err := Extract(result.Data)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if !bytes.Equal(ex.Message, msg) {
		t.Errorf("binary round-trip failed")
	}
}

func TestEmbed_EmptyMessage(t *testing.T) {
	carrier := buildPNG(50, 50, color.NRGBA{R: 100, G: 100, B: 100, A: 255})

	result, err := Embed(carrier, []byte{})
	if err != nil {
		t.Fatalf("Embed empty: %v", err)
	}
	ex, err := Extract(result.Data)
	if err != nil {
		t.Fatalf("Extract empty: %v", err)
	}
	if len(ex.Message) != 0 {
		t.Errorf("expected empty message, got %d bytes", len(ex.Message))
	}
}

func TestEmbed_MessageExceedsCapacity(t *testing.T) {
	// 10x10 PNG: capacity = (10*10*3 - 32) / 8 = (300-32)/8 = 33 bytes.
	carrier := buildPNG(10, 10, color.NRGBA{R: 50, G: 50, B: 50, A: 255})
	big := make([]byte, 100) // 100 > 33

	_, err := Embed(carrier, big)
	if err == nil {
		t.Error("expected error when message exceeds capacity")
	}
}

func TestEmbed_CapacityReported(t *testing.T) {
	// 100x100 PNG: capacity = (100*100*3 - 32) / 8 = (30000-32)/8 = 3746 bytes.
	carrier := buildPNG(100, 100, color.NRGBA{R: 0, G: 0, B: 0, A: 255})
	result, err := Embed(carrier, []byte("x"))
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	want := (100*100*3 - 32) / 8
	if result.CapacityBytes != want {
		t.Errorf("expected capacity %d, got %d", want, result.CapacityBytes)
	}
}

func TestExtract_UnmodifiedImage(t *testing.T) {
	// A solid white image has all channel LSBs = 1, so the 32-bit length
	// header decodes as 0xFFFFFFFF which exceeds any realistic capacity.
	carrier := buildPNG(50, 50, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF})
	_, err := Extract(carrier)
	if err == nil {
		t.Error("expected error extracting from image with no hidden message")
	}
}

func TestEmbed_UnsupportedFormat(t *testing.T) {
	_, err := Embed([]byte("not a PNG"), []byte("msg"))
	if err == nil {
		t.Error("expected error for non-PNG carrier")
	}
}

func TestExtract_UnsupportedFormat(t *testing.T) {
	_, err := Extract([]byte("not a PNG"))
	if err == nil {
		t.Error("expected error for non-PNG carrier")
	}
}

func TestEmbedExtract_PreservesImageDimensions(t *testing.T) {
	carrier := buildPNG(80, 60, color.NRGBA{R: 42, G: 84, B: 126, A: 255})
	result, err := Embed(carrier, []byte("dims check"))
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(result.Data))
	if err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	b := img.Bounds()
	if b.Dx() != 80 || b.Dy() != 60 {
		t.Errorf("dimensions changed: got %dx%d, want 80x60", b.Dx(), b.Dy())
	}
}
