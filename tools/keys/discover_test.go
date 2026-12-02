package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Samyoul/mcp-cypher-kit/tools/keybackends"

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

func TestDiscover_SSHAgent_WithKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "discover-test"}); err != nil {
		t.Fatalf("add key: %v", err)
	}
	startInMemorySSHAgent(t, kr)

	discovered, checked, _ := Discover([]string{"ssh-agent"})

	if len(discovered) != 1 {
		t.Fatalf("expected 1 discovered key, got %d", len(discovered))
	}
	if discovered[0].Ref != "discover-test" {
		t.Errorf("expected ref=discover-test, got %q", discovered[0].Ref)
	}
	if discovered[0].Algorithm != "ssh-ed25519" {
		t.Errorf("expected algorithm=ssh-ed25519, got %q", discovered[0].Algorithm)
	}
	if len(checked) == 0 || checked[0] != "ssh-agent" {
		t.Errorf("expected ssh-agent in checked, got %v", checked)
	}
}

func TestDiscover_SSHAgent_NoKeys(t *testing.T) {
	startInMemorySSHAgent(t, agent.NewKeyring())

	discovered, _, _ := Discover([]string{"ssh-agent"})

	if len(discovered) != 0 {
		t.Errorf("expected 0 discovered keys, got %d", len(discovered))
	}
}

func TestDiscover_SSHAgent_FallbackToFingerprint(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: ""}); err != nil {
		t.Fatalf("add key: %v", err)
	}
	startInMemorySSHAgent(t, kr)

	discovered, _, _ := Discover([]string{"ssh-agent"})

	if len(discovered) != 1 {
		t.Fatalf("expected 1 key, got %d", len(discovered))
	}
	if len(discovered[0].Ref) < 7 || discovered[0].Ref[:7] != "SHA256:" {
		t.Errorf("expected SHA256 fingerprint ref, got %q", discovered[0].Ref)
	}
}

func TestDiscover_SkipsUnavailableSources(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")

	discovered, _, skipped := Discover([]string{"ssh-agent"})

	if len(discovered) != 0 {
		t.Errorf("expected 0 discovered keys, got %d", len(discovered))
	}
	if _, ok := skipped["ssh-agent"]; !ok {
		t.Errorf("expected ssh-agent in skipped, got %+v", skipped)
	}
}

func TestAnnotateExpired(t *testing.T) {
	keys := []keybackends.DiscoveredKey{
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

func TestDiscover_UnknownSource(t *testing.T) {
	discovered, _, skipped := Discover([]string{"does-not-exist"})

	if len(discovered) != 0 {
		t.Errorf("expected 0 discovered keys, got %d", len(discovered))
	}
	if _, ok := skipped["does-not-exist"]; !ok {
		t.Errorf("expected does-not-exist in skipped, got %+v", skipped)
	}
}
