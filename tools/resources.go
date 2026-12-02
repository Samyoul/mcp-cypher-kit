package tools

import (
	"context"
	_ "embed"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

//go:embed resources/recipes.md
var recipesContent string

func registerResources(s *mcp.Server) {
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
