package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/ssh/agent"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Samyoul/mcp-cypher-kit/tools"
	"github.com/Samyoul/mcp-cypher-kit/tools/keys"
)

// version is set at build time via:
//
//	go build -ldflags "-X main.version=1.2.3" .
var version = "dev"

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

	// Build provenance
	fmt.Printf("  Version    %s\n", version)
	fmt.Printf("  Runtime    %s  %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Println()

	// Key registry
	home, _ := os.UserHomeDir()
	registryPath := filepath.Join(home, ".config", "mcp-cypher-kit", "keys.yaml")
	keyMap, _ := keys.ListKeys()
	backendCounts := map[string]int{}
	for _, e := range keyMap {
		backendCounts[e.Type]++
	}
	keyDetail := fmt.Sprintf("%d keys", len(keyMap))
	if len(keyMap) > 0 {
		parts := []string{}
		for _, t := range []string{"gpg", "ssh-agent", "keychain", "env"} {
			if n := backendCounts[t]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, t))
			}
		}
		keyDetail = fmt.Sprintf("%d keys  (%s)", len(keyMap), strings.Join(parts, ", "))
	}
	fmt.Printf("  Registry   %s\n", registryPath)
	fmt.Printf("             %s\n", keyDetail)
	fmt.Println()

	// Backend availability
	gpgVersion := "no"
	if path, err := exec.LookPath("gpg"); err == nil {
		if out, err := exec.Command(path, "--version").Output(); err == nil {
			first := strings.SplitN(string(out), "\n", 2)[0]
			gpgVersion = strings.TrimPrefix(first, "gpg (GnuPG) ")
		} else {
			gpgVersion = "yes"
		}
	}

	sshDetail := "no"
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if conn, err := net.Dial("unix", sock); err == nil {
			ag := agent.NewClient(conn)
			if agentKeys, err := ag.List(); err == nil {
				sshDetail = fmt.Sprintf("yes  (%d keys loaded)", len(agentKeys))
			} else {
				sshDetail = "yes"
			}
			conn.Close()
		} else {
			sshDetail = "yes (socket set, unreachable)"
		}
	}

	keychainDetail := "no"
	if runtime.GOOS == "darwin" {
		keychainDetail = "yes (stub — full CGO implementation pending)"
	}

	fmt.Printf("  GPG        %s\n", gpgVersion)
	fmt.Printf("  SSH agent  %s\n", sshDetail)
	fmt.Printf("  Keychain   %s\n", keychainDetail)
	fmt.Println()

	// Quick reference
	fmt.Printf("  Tools      21 available\n")
	fmt.Printf("  Docs       github.com/Samyoul/mcp-cypher-kit\n")
	fmt.Print(reset + "\n")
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
