package crypto

import "github.com/modelcontextprotocol/go-sdk/mcp"

func Register(s *mcp.Server) {
	registerHash(s)
	registerHMAC(s)
	registerMerkle(s)
}
