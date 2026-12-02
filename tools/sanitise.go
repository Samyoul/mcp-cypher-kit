package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Samyoul/mcp-cypher-kit/tools/sanitise"
	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type sanitiseArgs struct {
	Path     string `json:"path"               jsonschema:"path to the file to sanitise"`
	Output   string `json:"output,omitempty"   jsonschema:"output file path; defaults to <stem>_sanitised.<ext> in the same directory as the input"`
	Override bool   `json:"override,omitempty" jsonschema:"if true, overwrite the original file with the sanitised result instead of creating a new file"`
}

func handleSanitise(_ context.Context, _ *mcp.CallToolRequest, args sanitiseArgs) (*mcp.CallToolResult, any, error) {
	if args.Path == "" {
		return toolhelp.ErrResult("path is required")
	}
	if args.Override && args.Output != "" {
		return toolhelp.ErrResult("provide either output or override, not both")
	}

	input, err := os.ReadFile(args.Path)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not read file: %v", err))
	}

	result, err := sanitise.Strip(input)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	var outPath string
	switch {
	case args.Override:
		outPath = args.Path
	case args.Output != "":
		outPath = args.Output
	default:
		dir, base := filepath.Split(args.Path)
		ext := filepath.Ext(base)
		stem := base[:len(base)-len(ext)]
		outPath = filepath.Join(dir, stem+"_sanitised"+ext)
	}

	if err := os.WriteFile(outPath, result.Data, 0o600); err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not write sanitised file: %v", err))
	}

	stripped := result.Stripped
	if stripped == nil {
		stripped = []string{}
	}

	return toolhelp.TextResult(map[string]any{
		"format":      result.Format,
		"stripped":    stripped,
		"output_path": outPath,
		"size_before": len(input),
		"size_after":  len(result.Data),
	})
}

func registerSanitise(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "sanitise",
		Description: "Strip privacy-sensitive metadata from a file (JPEG, PNG, GIF, TIFF, WebP, MP3, MP4, MOV, PDF, DOCX, XLSX, PPTX) without re-encoding or altering content. JPEG/PNG: removes EXIF (location, device, timestamps), XMP, IPTC, and comments. GIF: removes Comment Extension blocks; preserves animation, looping, and all rendering data. TIFF: removes EXIF sub-IFD (device make/model, timestamps), GPS sub-IFD (location), XMP packet, IPTC, ImageDescription, Software, Artist, Copyright, and HostComputer; rewrites IFD in place and zeros external data blobs. WebP: removes EXIF and XMP chunks from the RIFF container; clears the corresponding VP8X flag bits; recalculates the RIFF file-size field. MP3: removes ID3v2 tags from the start of the file and ID3v1 tags (128-byte TAG block) from the end; audio frame data is preserved unchanged. MP4/MOV: converts udta (user data: GPS, encoder, author) and meta (iTunes tags) atoms inside moov to free atoms and zeros their content; clears creation and modification timestamps from mvhd and tkhd headers; no re-encoding or offset recalculation required. PDF: clears Info dictionary fields (Author, Title, Subject, Keywords, Creator) and the catalog XMP stream. Office (DOCX/XLSX/PPTX): clears core properties (creator, lastModifiedBy, title, subject, description, keywords, category, revision, timestamps) and app properties (Application, Company, Manager, Template); removes embedded thumbnails. By default writes to <stem>_sanitised.<ext> in the same directory (e.g. photo_sanitised.jpg); use output to specify a custom path, or override to overwrite the original.",
	}, handleSanitise)
}
