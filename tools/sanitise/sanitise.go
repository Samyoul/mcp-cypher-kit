// Package sanitise strips privacy-sensitive metadata from files without
// altering image content. Supported formats: JPEG, PNG, GIF, TIFF, WebP, MP3, MP4/MOV, PDF, DOCX, XLSX, PPTX.
package sanitise

import (
	"errors"
)

// Result holds the outcome of a sanitise operation.
type Result struct {
	Format   string   // detected format: "jpeg", "png", "gif", "tiff", "webp", "mp3", "mp4", "pdf", "docx", "xlsx", "pptx", "office"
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
	case isGIF(data):
		out, stripped, err := stripGIF(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "gif", Stripped: stripped, Data: out}, nil
	case isTIFF(data):
		out, stripped, err := stripTIFF(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "tiff", Stripped: stripped, Data: out}, nil
	case isWebP(data):
		out, stripped, err := stripWebP(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "webp", Stripped: stripped, Data: out}, nil
	case isMP3(data):
		out, stripped, err := stripMP3(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "mp3", Stripped: stripped, Data: out}, nil
	case isMP4(data):
		out, stripped, err := stripMP4(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "mp4", Stripped: stripped, Data: out}, nil
	case isPDF(data):
		out, stripped, err := stripPDF(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: "pdf", Stripped: stripped, Data: out}, nil
	case isOffice(data):
		out, format, stripped, err := stripOffice(data)
		if err != nil {
			return nil, err
		}
		return &Result{Format: format, Stripped: stripped, Data: out}, nil
	default:
		return nil, errors.New("unsupported format: provide a JPEG, PNG, GIF, TIFF, WebP, MP3, MP4, MOV, PDF, DOCX, XLSX or PPTX file")
	}
}
