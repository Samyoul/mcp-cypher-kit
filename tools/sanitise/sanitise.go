// Package sanitise strips privacy-sensitive metadata from files without
// altering image content. Supported formats: JPEG, PNG.
package sanitise

import (
	"bytes"
	"errors"
)

// Result holds the outcome of a sanitise operation.
type Result struct {
	Format   string   // detected format: "jpeg", "png"
	Stripped []string // metadata types removed (empty slice if none found)
	Data     []byte   // sanitised file content
}

// Strip detects the file format from data and strips metadata.
func Strip(data []byte) (*Result, error) {
	switch {
	case isJPEG(data):
		out, stripped, err := stripJPEG(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "jpeg", Stripped: stripped, Data: out}, nil
	case isPNG(data):
		out, stripped, err := stripPNG(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "png", Stripped: stripped, Data: out}, nil
	default:
		return nil, errors.New("unsupported format: provide a JPEG or PNG file")
	}
}

func isJPEG(data []byte) bool {
	return len(data) >= 2 && data[0] == 0xFF && data[1] == 0xD8
}

var pngSignature = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}

func isPNG(data []byte) bool {
	return len(data) >= 8 && bytes.Equal(data[:8], pngSignature)
}
