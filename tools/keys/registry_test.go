package keys

import (
	"os"
	"path/filepath"
	"testing"
)

// withTempRegistry redirects the config path to a temp directory for the
// duration of the test, restoring HOME afterwards.
func withTempRegistry(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
}

// mustRegister is a test setup helper that registers a key and fails the test on error.
func mustRegister(t *testing.T, name, keyType, ref, description string) {
	t.Helper()
	if _, err := RegisterKey(name, keyType, ref, description); err != nil {
		t.Fatalf("setup mustRegister: %v", err)
	}
}

// mustRemove is a test setup helper that removes a key and fails the test on error.
func mustRemove(t *testing.T, name string) {
	t.Helper()
	if err := RemoveKey(name); err != nil {
		t.Fatalf("setup mustRemove: %v", err)
	}
}

// --- RegisterKey ---

func TestKeyRegister_Valid(t *testing.T) {
	withTempRegistry(t)

	action, err := RegisterKey("my-key", "gpg", "DEADBEEF", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if action != "registered" {
		t.Errorf("expected action=registered, got %v", action)
	}
}

func TestKeyRegister_AllTypes(t *testing.T) {
	withTempRegistry(t)

	for _, typ := range []string{"gpg", "ssh-agent", "keychain", "env"} {
		_, err := RegisterKey("key-"+typ, typ, "some-ref", "")
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", typ, err)
		}
	}
}

func TestKeyRegister_UpdateExisting(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "my-key", "gpg", "OLD", "")

	action, err := RegisterKey("my-key", "gpg", "NEW", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if action != "updated" {
		t.Errorf("expected action=updated, got %v", action)
	}

	reg, err := loadRegistry()
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	if reg.Keys["my-key"].Ref != "NEW" {
		t.Errorf("expected ref=NEW, got %q", reg.Keys["my-key"].Ref)
	}
}

func TestKeyRegister_InvalidName(t *testing.T) {
	withTempRegistry(t)

	tests := []string{"", "has spaces", "has/slash", "toolongname-toolongname-toolongname-toolongname-toolongname-toolong"}
	for _, name := range tests {
		_, err := RegisterKey(name, "env", "MY_KEY", "")
		if err == nil {
			t.Errorf("%q: expected error for invalid name", name)
		}
	}
}

func TestKeyRegister_InvalidType(t *testing.T) {
	withTempRegistry(t)

	_, err := RegisterKey("my-key", "magic", "ref", "")
	if err == nil {
		t.Error("expected error for unknown type")
	}
}

func TestKeyRegister_EmptyRef(t *testing.T) {
	withTempRegistry(t)

	_, err := RegisterKey("my-key", "env", "", "")
	if err == nil {
		t.Error("expected error for empty ref")
	}
}

func TestKeyRegister_WithDescription(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "my-key", "env", "MY_KEY", "my signing key")

	reg, err := loadRegistry()
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	if reg.Keys["my-key"].Description != "my signing key" {
		t.Errorf("description not saved, got %q", reg.Keys["my-key"].Description)
	}
}

func TestKeyRegister_PersistedToDisk(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "saved-key", "env", "MY_VAR", "")

	reg, err := loadRegistry()
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	if _, ok := reg.Keys["saved-key"]; !ok {
		t.Error("key not persisted to disk")
	}
}

// --- ListKeys ---

func TestKeyList_Empty(t *testing.T) {
	withTempRegistry(t)

	keys, err := ListKeys()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("expected empty registry, got %d keys", len(keys))
	}
}

func TestKeyList_AfterRegister(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "key-a", "gpg", "AAAA", "")
	mustRegister(t, "key-b", "env", "MY_VAR", "")

	keys, err := ListKeys()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 2 {
		t.Errorf("expected 2 keys, got %d", len(keys))
	}
}

func TestKeyList_EntryFields(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "my-key", "gpg", "DEADBEEF", "test key")

	keys, err := ListKeys()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	entry, ok := keys["my-key"]
	if !ok {
		t.Fatal("expected my-key in registry")
	}
	if entry.Type != "gpg" {
		t.Errorf("expected type=gpg, got %q", entry.Type)
	}
	if entry.Ref != "DEADBEEF" {
		t.Errorf("expected ref=DEADBEEF, got %q", entry.Ref)
	}
	if entry.Description != "test key" {
		t.Errorf("expected description='test key', got %q", entry.Description)
	}
	if entry.AddedAt == "" {
		t.Error("expected non-empty added_at")
	}
}

// --- RemoveKey ---

func TestKeyRemove_Valid(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "my-key", "env", "MY_VAR", "")

	if err := RemoveKey("my-key"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestKeyRemove_NotFound(t *testing.T) {
	withTempRegistry(t)

	if err := RemoveKey("nonexistent"); err == nil {
		t.Error("expected error for missing key")
	}
}

func TestKeyRemove_EmptyName(t *testing.T) {
	withTempRegistry(t)

	if err := RemoveKey(""); err == nil {
		t.Error("expected error for empty name")
	}
}

func TestKeyRemove_RemovedFromDisk(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "my-key", "env", "MY_VAR", "")
	mustRemove(t, "my-key")

	reg, err := loadRegistry()
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	if _, ok := reg.Keys["my-key"]; ok {
		t.Error("key still present on disk after removal")
	}
}

func TestKeyRemove_OtherKeysUnaffected(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, "key-a", "env", "VAR_A", "")
	mustRegister(t, "key-b", "env", "VAR_B", "")
	mustRemove(t, "key-a")

	reg, err := loadRegistry()
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	if _, ok := reg.Keys["key-b"]; !ok {
		t.Error("key-b was incorrectly removed")
	}
}

// --- loadRegistry with corrupt file ---

func TestLoadRegistry_CorruptFile(t *testing.T) {
	withTempRegistry(t)

	path, err := configPath()
	if err != nil {
		t.Fatalf("configPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	// Unclosed flow mapping is invalid YAML syntax.
	if err := os.WriteFile(path, []byte("keys: {unclosed"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, loadErr := loadRegistry()
	if loadErr == nil {
		t.Error("expected error for corrupt registry file")
	}
}
