package web

import "github.com/modelcontextprotocol/go-sdk/mcp"

func Register(s *mcp.Server) {
	registerJWT(s)
	registerJWKS(s)
	registerCert(s)
}
