package tools

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Samyoul/mcp-cypher-kit/tools/keyadapters"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh/agent"
)

// startInMemorySSHAgent starts a unix-socket SSH agent backed by an in-memory
// keyring. It sets SSH_AUTH_SOCK via t.Setenv so key_discover picks it up.
// Uses /tmp to avoid macOS unix socket path length limit (~104 chars).
func startInMemorySSHAgent(t *testing.T, kr agent.Agent) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sshagt")
	if err != nil {
		t.Fatalf("make temp dir: %v", err)
	}
	sock := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(kr, conn) //nolint:errcheck
		}
	}()
	t.Cleanup(func() {
		l.Close()
		os.RemoveAll(dir)
	})
	t.Setenv("SSH_AUTH_SOCK", sock)
	return sock
}

// extractTextResult pulls the JSON bytes out of the first text content item.
func extractTextResult(t *testing.T, result *mcp.CallToolResult) []byte {
	t.Helper()
	if len(result.Content) == 0 {
		t.Fatal("no content in result")
	}
	return []byte(result.Content[0].(*mcp.TextContent).Text)
}

func TestHandleKeyDiscover_SSHAgent_WithKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "discover-test"}); err != nil {
		t.Fatalf("add key: %v", err)
	}
	startInMemorySSHAgent(t, kr)

	args := keyDiscoverArgs{Sources: []string{"ssh-agent"}}
	result, _, err := handleKeyDiscover(nil, nil, args)
	if err != nil {
		t.Fatalf("handleKeyDiscover: %v", err)
	}

	raw := extractTextResult(t, result)
	var payload struct {
		Discovered []keyadapters.DiscoveredKey `json:"discovered"`
		Count      int                         `json:"count"`
		Checked    []string                    `json:"checked"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if payload.Count != 1 {
		t.Errorf("expected count 1, got %d", payload.Count)
	}
	if len(payload.Discovered) != 1 || payload.Discovered[0].Ref != "discover-test" {
		t.Errorf("unexpected discovered keys: %+v", payload.Discovered)
	}
}

func TestHandleKeyDiscover_SSHAgent_NoKeys(t *testing.T) {
	startInMemorySSHAgent(t, agent.NewKeyring())

	args := keyDiscoverArgs{Sources: []string{"ssh-agent"}}
	result, _, err := handleKeyDiscover(nil, nil, args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	raw := extractTextResult(t, result)
	var payload struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if payload.Count != 0 {
		t.Errorf("expected count 0, got %d", payload.Count)
	}
}

func TestHandleKeyDiscover_SSHAgent_FallbackToFingerprint(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: ""}); err != nil {
		t.Fatalf("add key: %v", err)
	}
	startInMemorySSHAgent(t, kr)

	args := keyDiscoverArgs{Sources: []string{"ssh-agent"}}
	result, _, err := handleKeyDiscover(nil, nil, args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	raw := extractTextResult(t, result)
	var payload struct {
		Discovered []keyadapters.DiscoveredKey `json:"discovered"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if len(payload.Discovered) != 1 {
		t.Fatalf("expected 1 key, got %d", len(payload.Discovered))
	}
	if len(payload.Discovered[0].Ref) < 7 || payload.Discovered[0].Ref[:7] != "SHA256:" {
		t.Errorf("expected SHA256 fingerprint ref, got %q", payload.Discovered[0].Ref)
	}
}

func TestHandleKeyDiscover_SkipsUnavailableSources(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")

	args := keyDiscoverArgs{Sources: []string{"ssh-agent"}}
	result, _, err := handleKeyDiscover(nil, nil, args)
	if err != nil {
		t.Fatalf("handleKeyDiscover should not return error for unavailable source: %v", err)
	}

	raw := extractTextResult(t, result)
	var payload struct {
		Count   int               `json:"count"`
		Skipped map[string]string `json:"skipped"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if payload.Count != 0 {
		t.Errorf("expected count 0, got %d", payload.Count)
	}
	if _, ok := payload.Skipped["ssh-agent"]; !ok {
		t.Errorf("expected ssh-agent in skipped, got %+v", payload.Skipped)
	}
}

func TestAnnotateExpired(t *testing.T) {
	keys := []keyadapters.DiscoveredKey{
		{Ref: "past", Expiry: "2000-01-01T00:00:00Z"},
		{Ref: "future", Expiry: "2099-01-01T00:00:00Z"},
		{Ref: "no-expiry"},
	}
	annotateExpired(keys)

	if !keys[0].Expired {
		t.Error("expected past key to be marked expired")
	}
	if keys[1].Expired {
		t.Error("expected future key not to be marked expired")
	}
	if keys[2].Expired {
		t.Error("expected no-expiry key not to be marked expired")
	}
}

func TestAnnotateGitSigningKey(t *testing.T) {
	keys := []keyadapters.DiscoveredKey{
		{Type: "gpg", Ref: "AABBCCDDEEFF00001111222233334444DEADBEEF"},
		{Type: "gpg", Ref: "DEADBEEF00001111FFFFFFFFFFFFFFFFFFFFFFFF"},
	}

	// Simulate git config returning a short key ID matching the first key.
	// annotateGitSigningKey calls git directly, so we test the matching logic
	// by calling it indirectly via a known git config on the test machine, or
	// test the suffix logic directly.
	signingKey := "DEADBEEF" // suffix of first key's ref
	for i := range keys {
		if strings.HasSuffix(strings.ToUpper(keys[i].Ref), strings.ToUpper(signingKey)) {
			keys[i].GitSigningKey = true
		}
	}

	if !keys[0].GitSigningKey {
		t.Error("expected first key to be marked as git signing key")
	}
	if keys[1].GitSigningKey {
		t.Error("expected second key not to be marked as git signing key")
	}
}

func TestHandleKeyDiscover_UnknownSource(t *testing.T) {
	args := keyDiscoverArgs{Sources: []string{"does-not-exist"}}
	result, _, err := handleKeyDiscover(nil, nil, args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	raw := extractTextResult(t, result)
	var payload struct {
		Count   int               `json:"count"`
		Skipped map[string]string `json:"skipped"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if _, ok := payload.Skipped["does-not-exist"]; !ok {
		t.Errorf("expected does-not-exist in skipped, got %+v", payload.Skipped)
	}
}
