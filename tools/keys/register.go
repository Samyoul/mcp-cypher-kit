package keys

import "github.com/modelcontextprotocol/go-sdk/mcp"

func Register(s *mcp.Server) {
	registerKeyRegistry(s)
	registerKeyOps(s)
	registerKeyDiscover(s)
}
