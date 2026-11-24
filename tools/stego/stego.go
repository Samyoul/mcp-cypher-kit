// Package stego implements steganographic embedding and extraction.
// The existence of a hidden message is concealed by encoding it into the
// least-significant bits of an image's colour channels.
package stego

import (
	"bytes"
	"errors"
)

var pngSig = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}

func isSupportedCarrier(data []byte) bool {
	return len(data) >= 8 && bytes.Equal(data[:8], pngSig)
}

// EmbedResult holds the output of a steganographic embed operation.
type EmbedResult struct {
	Format        string // carrier format: "png"
	Data          []byte // modified carrier bytes
	CapacityBytes int    // maximum message size for this carrier
	MessageBytes  int    // number of message bytes embedded
}

// ExtractResult holds the output of a steganographic extract operation.
type ExtractResult struct {
	Format  string // carrier format: "png"
	Message []byte // recovered message bytes
}

// Embed hides message inside carrier using LSB steganography.
// The carrier must be a PNG image. Each pixel's R, G, B channels
// contribute one bit. A 32-bit length header precedes the message bits.
func Embed(carrier, message []byte) (*EmbedResult, error) {
	if !isSupportedCarrier(carrier) {
		return nil, errors.New("steganography: unsupported carrier; provide a PNG image")
	}
	data, capacity, err := embedLSBPNG(carrier, message)
	if err != nil {
		return nil, err
	}
	return &EmbedResult{
		Format:        "png",
		Data:          data,
		CapacityBytes: capacity,
		MessageBytes:  len(message),
	}, nil
}

// Extract recovers a message previously hidden with Embed.
// Returns an error if the image does not appear to contain a message.
func Extract(carrier []byte) (*ExtractResult, error) {
	if !isSupportedCarrier(carrier) {
		return nil, errors.New("steganography: unsupported carrier; provide a PNG image")
	}
	msg, err := extractLSBPNG(carrier)
	if err != nil {
		return nil, err
	}
	return &ExtractResult{Format: "png", Message: msg}, nil
}
