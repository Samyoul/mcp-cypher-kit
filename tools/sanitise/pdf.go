package sanitise

import (
	"bytes"
	"context"
	"fmt"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

func isPDF(data []byte) bool {
	return len(data) >= 5 && bytes.Equal(data[:5], []byte("%PDF-"))
}

func pdfConf() *model.Configuration {
	c := model.NewStatelessConfiguration()
	c.ValidationMode = model.ValidationRelaxed
	return c
}

func stripPDF(data []byte) ([]byte, []string, error) {
	ctx, err := api.ReadValidateAndOptimize(context.Background(), bytes.NewReader(data), pdfConf(), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("parse PDF: %w", err)
	}

	var stripped []string
	seen := map[string]bool{}

	// Clear standard Info dictionary fields that identify the author/creator.
	// Producer, CreationDate and ModDate are always rewritten by pdfcpu, so they
	// do not need to be cleared here.
	if ctx.Info != nil {
		d, err := ctx.DereferenceDict(*ctx.Info)
		if err == nil && d != nil {
			for _, key := range []string{"Title", "Author", "Subject", "Keywords", "Creator"} {
				if _, found := d.Find(key); found {
					d.Delete(key)
					if !seen["info-dict"] {
						stripped = append(stripped, "info-dict")
						seen["info-dict"] = true
					}
				}
			}
		}
	}

	// Remove catalog XMP metadata stream.
	rootDict, err := ctx.Catalog()
	if err == nil && rootDict != nil {
		if _, found := rootDict.Find("Metadata"); found {
			rootDict.Delete("Metadata")
			if !seen["xmp"] {
				stripped = append(stripped, "xmp")
				seen["xmp"] = true
			}
		}
	}

	var buf bytes.Buffer
	if err := api.Write(context.Background(), ctx, &buf, pdfConf()); err != nil {
		return nil, nil, fmt.Errorf("write PDF: %w", err)
	}

	return buf.Bytes(), stripped, nil
}
