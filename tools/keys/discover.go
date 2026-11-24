package keys

import (
	"time"

	"github.com/Samyoul/mcp-cypher-kit/tools/keyadapters"
)

var allDiscoverySources = []string{"gpg", "ssh-agent", "keychain"}

// Discover queries the given sources for available cryptographic keys.
// discovered is nil if no keys are found; callers should treat nil as empty.
func Discover(sources []string) (discovered []keyadapters.DiscoveredKey, checked []string, skipped map[string]string) {
	if len(sources) == 0 {
		sources = allDiscoverySources
	}

	skipped = map[string]string{}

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

	annotateExpired(discovered)
	return
}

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
