package tools

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/Samyoul/mcp-cypher-kit/tools/stego"
	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type stegoEmbedArgs struct {
	Data            string `json:"data,omitempty"            jsonschema:"base64-encoded PNG carrier image; use instead of path"`
	Path            string `json:"path,omitempty"            jsonschema:"path to a PNG carrier image; the result is written back in-place and also returned as base64"`
	Message         string `json:"message"                   jsonschema:"message to hide; plain UTF-8 by default, or base64 binary if message_encoding is base64"`
	MessageEncoding string `json:"message_encoding,omitempty" jsonschema:"encoding of the message field: omit for UTF-8 string, base64 for binary data"`
}

type stegoExtractArgs struct {
	Data            string `json:"data,omitempty"            jsonschema:"base64-encoded PNG image to extract from; use instead of path"`
	Path            string `json:"path,omitempty"            jsonschema:"path to a PNG image to extract from"`
	MessageEncoding string `json:"message_encoding,omitempty" jsonschema:"desired encoding for the returned message: omit for UTF-8 string, base64 for raw bytes"`
}

func handleStegoEmbed(_ context.Context, _ *mcp.CallToolRequest, args stegoEmbedArgs) (*mcp.CallToolResult, any, error) {
	if args.Data == "" && args.Path == "" {
		return toolhelp.ErrResult("provide either data (base64) or path")
	}
	if args.Data != "" && args.Path != "" {
		return toolhelp.ErrResult("provide either data or path, not both")
	}
	if args.Message == "" {
		return toolhelp.ErrResult("message is required")
	}

	var carrier []byte
	var err error
	if args.Path != "" {
		carrier, err = os.ReadFile(args.Path)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("could not read file: %v", err))
		}
	} else {
		carrier, err = base64.StdEncoding.DecodeString(args.Data)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("invalid base64 data: %v", err))
		}
	}

	message, err := toolhelp.DecodeData(args.Message, args.MessageEncoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid message: %v", err))
	}

	result, err := stego.Embed(carrier, message)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	if args.Path != "" {
		if err := os.WriteFile(args.Path, result.Data, 0o600); err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("could not write file: %v", err))
		}
	}

	return toolhelp.TextResult(map[string]any{
		"format":         result.Format,
		"capacity_bytes": result.CapacityBytes,
		"message_bytes":  result.MessageBytes,
		"data":           base64.StdEncoding.EncodeToString(result.Data),
	})
}

func handleStegoExtract(_ context.Context, _ *mcp.CallToolRequest, args stegoExtractArgs) (*mcp.CallToolResult, any, error) {
	if args.Data == "" && args.Path == "" {
		return toolhelp.ErrResult("provide either data (base64) or path")
	}
	if args.Data != "" && args.Path != "" {
		return toolhelp.ErrResult("provide either data or path, not both")
	}

	var carrier []byte
	var err error
	if args.Path != "" {
		carrier, err = os.ReadFile(args.Path)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("could not read file: %v", err))
		}
	} else {
		carrier, err = base64.StdEncoding.DecodeString(args.Data)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("invalid base64 data: %v", err))
		}
	}

	result, err := stego.Extract(carrier)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	msg, err := toolhelp.EncodeData(result.Message, args.MessageEncoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("cannot encode message: %v", err))
	}

	resp := map[string]any{
		"format":  result.Format,
		"message": msg,
	}
	if args.MessageEncoding != "" {
		resp["message_encoding"] = args.MessageEncoding
	}
	return toolhelp.TextResult(resp)
}

func registerStego(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "stego_embed",
		Description: "Hide a message inside a PNG image using LSB (least-significant-bit) steganography. Each pixel's R, G, B channels contribute one bit; a 32-bit length header precedes the message bits so the carrier size in pixels limits message size. The image is visually unchanged. For meaningful privacy, encrypt the message first (e.g. with key_encrypt) before embedding. Accepts base64 PNG content or a file path; path input is written back in-place.",
	}, handleStegoEmbed)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "stego_extract",
		Description: "Extract a message hidden by stego_embed from a PNG image. Reads LSBs of R, G, B channels in raster order; the first 32 bits encode the message length. Returns an error if no message is detected. Accepts base64 PNG content or a file path.",
	}, handleStegoExtract)
}
