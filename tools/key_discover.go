package tools

import (
	"context"
	"os/exec"
	"strings"
	"time"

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
			continue
		}
		if a, ok := adapter.(keyadapters.Annotator); ok {
			a.Annotate(keys)
		}
		checked = append(checked, source)
		discovered = append(discovered, keys...)
	}

	if discovered == nil {
		discovered = []keyadapters.DiscoveredKey{}
	}

	annotateExpired(discovered)
	annotateGitSigningKey(discovered)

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

// annotateExpired marks keys whose expiry date is in the past.
func annotateExpired(keys []keyadapters.DiscoveredKey) {
	now := time.Now().UTC()
	for i := range keys {
		if keys[i].Expiry == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, keys[i].Expiry)
		if err != nil {
			continue
		}
		if t.Before(now) {
			keys[i].Expired = true
		}
	}
}

// annotateGitSigningKey reads git config user.signingkey and marks the
// matching discovered key. Git stores either a full fingerprint or a short
// key ID (last N hex chars); we match by checking if the ref ends with the
// configured value (case-insensitive).
func annotateGitSigningKey(keys []keyadapters.DiscoveredKey) {
	out, err := exec.Command("git", "config", "--global", "user.signingkey").Output()
	if err != nil {
		return
	}
	signingKey := strings.ToUpper(strings.TrimSpace(string(out)))
	if signingKey == "" {
		return
	}
	for i := range keys {
		if strings.HasSuffix(strings.ToUpper(keys[i].Ref), signingKey) {
			keys[i].GitSigningKey = true
		}
	}
}

func registerKeyDiscover(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_discover",
		Description: "Discover cryptographic keys available on this system from gpg, ssh-agent, and macOS keychain. Returns keys ready to register with key_register. Specify sources to limit which systems are queried; defaults to all.",
	}, handleKeyDiscover)
}
