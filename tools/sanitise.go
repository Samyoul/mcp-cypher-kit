package tools

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/Samyoul/mcp-cypher-kit/tools/sanitise"
	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type sanitiseArgs struct {
	Data string `json:"data,omitempty" jsonschema:"base64-encoded file content to sanitise; use instead of path"`
	Path string `json:"path,omitempty" jsonschema:"path to a file to sanitise; the result is written back in-place and also returned as base64"`
}

func handleSanitise(_ context.Context, _ *mcp.CallToolRequest, args sanitiseArgs) (*mcp.CallToolResult, any, error) {
	if args.Data == "" && args.Path == "" {
		return toolhelp.ErrResult("provide either data (base64) or path")
	}
	if args.Data != "" && args.Path != "" {
		return toolhelp.ErrResult("provide either data or path, not both")
	}

	var input []byte
	var err error

	if args.Path != "" {
		input, err = os.ReadFile(args.Path)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("could not read file: %v", err))
		}
	} else {
		input, err = base64.StdEncoding.DecodeString(args.Data)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("invalid base64 data: %v", err))
		}
	}

	result, err := sanitise.Strip(input)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	if args.Path != "" {
		if err := os.WriteFile(args.Path, result.Data, 0o600); err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("could not write sanitised file: %v", err))
		}
	}

	stripped := result.Stripped
	if stripped == nil {
		stripped = []string{}
	}

	return toolhelp.TextResult(map[string]any{
		"format":      result.Format,
		"stripped":    stripped,
		"data":        base64.StdEncoding.EncodeToString(result.Data),
		"size_before": len(input),
		"size_after":  len(result.Data),
	})
}

func registerSanitise(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "sanitise",
		Description: "Strip privacy-sensitive metadata from files (JPEG, PNG, GIF, TIFF, WebP, MP3, MP4, MOV, PDF, DOCX, XLSX, PPTX) without re-encoding or altering content. JPEG/PNG: removes EXIF (location, device, timestamps), XMP, IPTC, and comments. GIF: removes Comment Extension blocks; preserves animation, looping, and all rendering data. TIFF: removes EXIF sub-IFD (device make/model, timestamps), GPS sub-IFD (location), XMP packet, IPTC, ImageDescription, Software, Artist, Copyright, and HostComputer; rewrites IFD in place and zeros external data blobs. WebP: removes EXIF and XMP chunks from the RIFF container; clears the corresponding VP8X flag bits; recalculates the RIFF file-size field. MP3: removes ID3v2 tags from the start of the file and ID3v1 tags (128-byte TAG block) from the end; audio frame data is preserved unchanged. MP4/MOV: converts udta (user data: GPS, encoder, author) and meta (iTunes tags) atoms inside moov to free atoms and zeros their content; clears creation and modification timestamps from mvhd and tkhd headers; no re-encoding or offset recalculation required. PDF: clears Info dictionary fields (Author, Title, Subject, Keywords, Creator) and the catalog XMP stream. Office (DOCX/XLSX/PPTX): clears core properties (creator, lastModifiedBy, title, subject, description, keywords, category, revision, timestamps) and app properties (Application, Company, Manager, Template); removes embedded thumbnails. Accepts base64 file content or a file path; path input is written back in-place.",
	}, handleSanitise)
}
