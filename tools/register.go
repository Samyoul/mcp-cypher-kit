package tools

import "github.com/modelcontextprotocol/go-sdk/mcp"

// Register registers all tools into the MCP server.
func Register(s *mcp.Server) {
	registerHash(s)
	registerHMAC(s)
	registerMerkle(s)
	registerJWT(s)
	registerJWKS(s)
	registerCert(s)
	registerKeyRegistry(s)
	registerKeyOps(s)
	registerKeyDiscover(s)
	registerFileSig(s)
	registerSanitise(s)
	registerStego(s)
	registerResources(s)
}
