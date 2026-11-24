package tools

import (
	"github.com/Samyoul/mcp-cypher-kit/tools/crypto"
	"github.com/Samyoul/mcp-cypher-kit/tools/keys"
	"github.com/Samyoul/mcp-cypher-kit/tools/web"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Register registers each tool in the package into the MCP server.
func Register(s *mcp.Server) {
	crypto.Register(s)
	web.Register(s)
	keys.Register(s)
	registerSanitise(s)
	registerStego(s)
}
