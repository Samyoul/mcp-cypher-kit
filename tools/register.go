package tools

import "github.com/modelcontextprotocol/go-sdk/mcp"

// Register registers each tool in the package into the MCP server.
func Register(s *mcp.Server) {
	registerJWT(s)
	registerJWKS(s)
	registerHash(s)
	registerMerkle(s)
	registerCert(s)
	registerKeyRegistry(s)
	registerKeyOps(s)
	registerKeyDiscover(s)
	registerHMAC(s)
	registerSanitise(s)
	registerStego(s)
}
