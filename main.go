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

func printBanner() {
	const green = "\033[32m"
	const reset = "\033[0m"
	fmt.Print(green + `
_________               .__                    ____  __.__  __    
╲_   ___ ╲___.__.______ │  │__   ___________  │    │╱ _│__│╱  │_     @..@
╱    ╲  ╲<   │  │╲____ ╲│  │  ╲_╱ __ ╲_  __ ╲ │      < │  ╲   __╲   (----)
╲     ╲___╲___  ││  │_> >   Y  ╲  ___╱│  │ ╲╱ │    │  ╲│  ││  │    ( >__< )
 ╲______  ╱ ____││   __╱│___│  ╱╲___  >__│    │____│__ ╲__││__│    ^^ ~~ ^^
        ╲╱╲╱     │__│        ╲╱     ╲╱                ╲╱          
`)
	fmt.Printf("  v%s%s\n\n", version, reset)
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	showInfo := flag.Bool("info", false, "print banner and version, then exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		os.Exit(0)
	}

	if *showInfo {
		printBanner()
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
