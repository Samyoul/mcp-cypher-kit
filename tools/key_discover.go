package tools

import (
	"context"

	"github.com/Samyoul/mcp-cypher-kit/tools/keyadapters"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var allDiscoverySources = []string{"gpg", "ssh-agent", "keychain"}

type keyDiscoverArgs struct {
	Sources []string `json:"sources,omitempty" jsonschema:"sources to query: gpg, ssh-agent, keychain; defaults to all"`
}

func handleKeyDiscover(_ context.Context, _ *mcp.CallToolRequest, args keyDiscoverArgs) (*mcp.CallToolResult, any, error) {
	sources := args.Sources
	if len(sources) == 0 {
		sources = allDiscoverySources
	}

	var discovered []keyadapters.DiscoveredKey
	checked := []string{}
	skipped := map[string]string{}

	for _, source := range sources {
		adapter, err := keyadapters.AdapterFor(source)
		if err != nil {
			skipped[source] = err.Error()
			continue
		}
		d, ok := adapter.(keyadapters.Discoverer)
		if !ok {
			skipped[source] = source + " does not support discovery"
			continue
		}
		keys, err := d.Discover()
		if err != nil {
			skipped[source] = err.Error()
		} else {
			checked = append(checked, source)
			discovered = append(discovered, keys...)
		}
	}

	if discovered == nil {
		discovered = []keyadapters.DiscoveredKey{}
	}

	result := map[string]any{
		"discovered": discovered,
		"count":      len(discovered),
		"checked":    checked,
	}
	if len(skipped) > 0 {
		result["skipped"] = skipped
	}
	return textResult(result)
}

func registerKeyDiscover(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_discover",
		Description: "Discover cryptographic keys available on this system from gpg, ssh-agent, and macOS keychain. Returns keys ready to register with key_register. Specify sources to limit which systems are queried; defaults to all.",
	}, handleKeyDiscover)
}
