package stego

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
)

// lsbPut sets the LSB of the channel at bit position bitPos in the NRGBA pixel
// data. Bit positions map sequentially over R, G, B channels in raster order:
// pixel 0 → [R=bit 0, G=bit 1, B=bit 2], pixel 1 → [R=bit 3, ...], etc.
func lsbPut(pix []byte, bitPos int, bit byte) {
	pixIdx := bitPos / 3
	channel := bitPos % 3        // 0=R, 1=G, 2=B
	offset := 4*pixIdx + channel // stride 4: R,G,B,A per pixel
	pix[offset] = (pix[offset] & 0xFE) | (bit & 1)
}

// lsbGet reads the LSB at bit position bitPos from the NRGBA pixel data.
func lsbGet(pix []byte, bitPos int) byte {
	pixIdx := bitPos / 3
	channel := bitPos % 3
	offset := 4*pixIdx + channel
	return pix[offset] & 1
}

// storeBits writes data into the NRGBA pixel LSBs starting at bit position
// startBit. Bits are stored MSB-first within each byte.
func storeBits(pix []byte, startBit int, data []byte) {
	for i, b := range data {
		for bit := 0; bit < 8; bit++ {
			lsbPut(pix, startBit+i*8+bit, (b>>(7-bit))&1)
		}
	}
}

// loadBits reads count bytes from the NRGBA pixel LSBs starting at startBit.
func loadBits(pix []byte, startBit, count int) []byte {
	out := make([]byte, count)
	for i := range out {
		for bit := 0; bit < 8; bit++ {
			out[i] |= lsbGet(pix, startBit+i*8+bit) << (7 - bit)
		}
	}
	return out
}

// embedLSBPNG encodes message into the LSBs of a PNG carrier's RGB channels.
// Returns the modified PNG bytes and the carrier's total capacity in bytes.
// Layout: bits 0-31 = uint32 message length (big-endian), bits 32+ = message.
func embedLSBPNG(carrier, message []byte) ([]byte, int, error) {
	img, err := png.Decode(bytes.NewReader(carrier))
	if err != nil {
		return nil, 0, fmt.Errorf("stego: cannot decode PNG: %w", err)
	}

	bounds := img.Bounds()
	totalBits := bounds.Dx() * bounds.Dy() * 3
	capacityBytes := (totalBits - 32) / 8

	if capacityBytes < 0 {
		return nil, 0, errors.New("stego: image too small to carry a message")
	}
	if len(message) > capacityBytes {
		return nil, capacityBytes, fmt.Errorf("stego: message (%d bytes) exceeds carrier capacity (%d bytes)",
			len(message), capacityBytes)
	}

	nrgba := image.NewNRGBA(bounds)
	draw.Draw(nrgba, bounds, img, bounds.Min, draw.Src)

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(message)))
	storeBits(nrgba.Pix, 0, lenBuf[:])
	storeBits(nrgba.Pix, 32, message)

	var buf bytes.Buffer
	if err := png.Encode(&buf, nrgba); err != nil {
		return nil, capacityBytes, fmt.Errorf("stego: cannot re-encode PNG: %w", err)
	}
	return buf.Bytes(), capacityBytes, nil
}

// extractLSBPNG recovers a message embedded with embedLSBPNG.
func extractLSBPNG(carrier []byte) ([]byte, error) {
	img, err := png.Decode(bytes.NewReader(carrier))
	if err != nil {
		return nil, fmt.Errorf("stego: cannot decode PNG: %w", err)
	}

	bounds := img.Bounds()
	totalBits := bounds.Dx() * bounds.Dy() * 3
	capacityBytes := (totalBits - 32) / 8

	if capacityBytes < 0 {
		return nil, errors.New("stego: image too small to contain a message")
	}

	nrgba := image.NewNRGBA(bounds)
	draw.Draw(nrgba, bounds, img, bounds.Min, draw.Src)

	lenBytes := loadBits(nrgba.Pix, 0, 4)
	msgLen := int(binary.BigEndian.Uint32(lenBytes))

	if msgLen > capacityBytes {
		return nil, fmt.Errorf("stego: no hidden message found (length field %d exceeds capacity %d)",
			msgLen, capacityBytes)
	}

	return loadBits(nrgba.Pix, 32, msgLen), nil
}
