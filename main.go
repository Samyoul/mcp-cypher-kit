package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Samyoul/mcp-cypher-kit/tools"
)

// version is set at build time via:
//
//	go build -ldflags "-X main.version=1.2.3" .
var version = "1.0.0"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		os.Exit(0)
	}

	tools.SetVersion(version)

	s := mcp.NewServer(&mcp.Implementation{
		Name:    "mcp-cypher-kit",
		Version: version,
	}, nil)

	tools.Register(s)

	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
