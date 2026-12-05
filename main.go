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

type infoData struct {
	version        string
	goVersion      string
	osArch         string
	registryPath   string
	keyDetail      string
	gpgVersion     string
	sshDetail      string
	keychainDetail string
}

func gatherInfo() infoData {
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

	gpgVersion := "not found"
	if path, err := exec.LookPath("gpg"); err == nil {
		if out, err := exec.Command(path, "--version").Output(); err == nil {
			first := strings.SplitN(string(out), "\n", 2)[0]
			gpgVersion = strings.TrimPrefix(first, "gpg (GnuPG) ")
		} else {
			gpgVersion = "yes"
		}
	}

	sshVersion := ""
	if sshPath, err := exec.LookPath("ssh"); err == nil {
		cmd := exec.Command(sshPath, "-V")
		if out, err := cmd.CombinedOutput(); err == nil {
			sshVersion = strings.TrimSpace(string(out))
		}
	}

	sshDetail := "no"
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if conn, err := net.Dial("unix", sock); err == nil {
			ag := agent.NewClient(conn)
			if agentKeys, err := ag.List(); err == nil {
				sshDetail = fmt.Sprintf("%s  (%d keys loaded)", sshVersion, len(agentKeys))
			} else {
				sshDetail = sshVersion
			}
			conn.Close()
		} else {
			sshDetail = fmt.Sprintf("%s  (socket set, unreachable)", sshVersion)
		}
	}

	keychainDetail := "no"
	if runtime.GOOS == "darwin" {
		keychainDetail = "yes (stub — full CGO implementation pending)"
	}

	return infoData{
		version:        version,
		goVersion:      runtime.Version(),
		osArch:         runtime.GOOS + "/" + runtime.GOARCH,
		registryPath:   registryPath,
		keyDetail:      keyDetail,
		gpgVersion:     gpgVersion,
		sshDetail:      sshDetail,
		keychainDetail: keychainDetail,
	}
}


func printBanner(info infoData) {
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

	fmt.Printf("  Version    %s\n", info.version)
	fmt.Printf("  Runtime    %s  %s\n", info.goVersion, info.osArch)
	fmt.Println()

	fmt.Printf("  Registry   %s\n", info.registryPath)
	fmt.Printf("             %s\n", info.keyDetail)
	fmt.Println()

	fmt.Printf("  GPG        %s\n", info.gpgVersion)
	fmt.Printf("  SSH agent  %s\n", info.sshDetail)
	fmt.Printf("  Keychain   %s\n", info.keychainDetail)
	fmt.Println()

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
		printBanner(gatherInfo())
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
