package main

import (
	"context"
	"log"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Samyoul/mcp-crypto/tools"
)

func main() {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    "mcp-crypto",
		Version: "0.1.0",
	}, nil)

	tools.Register(s)

	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
