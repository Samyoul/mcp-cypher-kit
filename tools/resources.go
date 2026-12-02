package tools

import (
	"context"
	_ "embed"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

//go:embed resources/recipes.md
var recipesContent string

var serverVersion = "dev"

// SetVersion sets the version string exposed via the cypher-kit://version resource.
// Call this before Register.
func SetVersion(v string) { serverVersion = v }

func registerResources(s *mcp.Server) {
	s.AddResource(&mcp.Resource{
		URI:         "cypher-kit://version",
		MIMEType:    "text/plain",
		Name:        "Version",
		Description: "The mcp-cypher-kit server version.",
	}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "cypher-kit://version",
				MIMEType: "text/plain",
				Text:     serverVersion,
			}},
		}, nil
	})

	s.AddResource(&mcp.Resource{
		URI:         "cypher-kit://recipes",
		MIMEType:    "text/markdown",
		Name:        "Recipes",
		Description: "Practical examples for every cypher-kit tool, including multi-tool workflows.",
	}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "cypher-kit://recipes",
				MIMEType: "text/markdown",
				Text:     recipesContent,
			}},
		}, nil
	})
}
