package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// withTempRegistry redirects the config path to a temp directory for the
// duration of the test, restoring HOME afterwards.
func withTempRegistry(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
}

// mustRegister is a test setup helper that registers a key and fails the test
// if the operation returns an error or an error result.
func mustRegister(t *testing.T, args keyRegisterArgs) {
	t.Helper()
	result, _, err := handleKeyRegister(context.Background(), nil, args)
	if err != nil {
		t.Fatalf("setup mustRegister: %v", err)
	}
	if result.IsError {
		t.Fatalf("setup mustRegister error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
}

// mustRemove is a test setup helper that removes a key and fails the test if
// the operation returns an error or an error result.
func mustRemove(t *testing.T, name string) {
	t.Helper()
	result, _, err := handleKeyRemove(context.Background(), nil, keyRemoveArgs{Name: name})
	if err != nil {
		t.Fatalf("setup mustRemove: %v", err)
	}
	if result.IsError {
		t.Fatalf("setup mustRemove error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
}

// --- handleKeyRegister ---

func TestKeyRegister_Valid(t *testing.T) {
	withTempRegistry(t)

	result, _, err := handleKeyRegister(context.Background(), nil, keyRegisterArgs{
		Name: "my-key",
		Type: "gpg",
		Ref:  "DEADBEEF",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["action"] != "registered" {
		t.Errorf("expected action=registered, got %v", out["action"])
	}
	if out["name"] != "my-key" {
		t.Errorf("expected name=my-key, got %v", out["name"])
	}
}

func TestKeyRegister_AllTypes(t *testing.T) {
	withTempRegistry(t)

	for _, typ := range []string{"gpg", "ssh-agent", "keychain", "env"} {
		result, _, err := handleKeyRegister(context.Background(), nil, keyRegisterArgs{
			Name: "key-" + typ,
			Type: typ,
			Ref:  "some-ref",
		})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", typ, err)
		}
		if result.IsError {
			t.Errorf("%s: unexpected error result: %s", typ, result.Content[0].(*mcp.TextContent).Text)
		}
	}
}

func TestKeyRegister_UpdateExisting(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, keyRegisterArgs{Name: "my-key", Type: "gpg", Ref: "OLD"})

	result, _, err := handleKeyRegister(context.Background(), nil, keyRegisterArgs{
		Name: "my-key",
		Type: "gpg",
		Ref:  "NEW",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["action"] != "updated" {
		t.Errorf("expected action=updated, got %v", out["action"])
	}
	if out["ref"] != "NEW" {
		t.Errorf("expected ref=NEW, got %v", out["ref"])
	}
}

func TestKeyRegister_InvalidName(t *testing.T) {
	withTempRegistry(t)

	tests := []string{"", "has spaces", "has/slash", "toolongname-toolongname-toolongname-toolongname-toolongname-toolong"}
	for _, name := range tests {
		result, _, err := handleKeyRegister(context.Background(), nil, keyRegisterArgs{
			Name: name,
			Type: "env",
			Ref:  "MY_KEY",
		})
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", name, err)
		}
		if !result.IsError {
			t.Errorf("%q: expected error result for invalid name", name)
		}
	}
}

func TestKeyRegister_InvalidType(t *testing.T) {
	withTempRegistry(t)

	result, _, err := handleKeyRegister(context.Background(), nil, keyRegisterArgs{
		Name: "my-key",
		Type: "magic",
		Ref:  "ref",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unknown type")
	}
}

func TestKeyRegister_EmptyRef(t *testing.T) {
	withTempRegistry(t)

	result, _, err := handleKeyRegister(context.Background(), nil, keyRegisterArgs{
		Name: "my-key",
		Type: "env",
		Ref:  "",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for empty ref")
	}
}

func TestKeyRegister_WithDescription(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, keyRegisterArgs{
		Name:        "my-key",
		Type:        "env",
		Ref:         "MY_KEY",
		Description: "my signing key",
	})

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

	mustRegister(t, keyRegisterArgs{Name: "saved-key", Type: "env", Ref: "MY_VAR"})

	reg, err := loadRegistry()
	if err != nil {
		t.Fatalf("loadRegistry: %v", err)
	}
	if _, ok := reg.Keys["saved-key"]; !ok {
		t.Error("key not persisted to disk")
	}
}

// --- handleKeyList ---

func TestKeyList_Empty(t *testing.T) {
	withTempRegistry(t)

	result, _, err := handleKeyList(context.Background(), nil, struct{}{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["count"] != float64(0) {
		t.Errorf("expected count=0, got %v", out["count"])
	}
}

func TestKeyList_AfterRegister(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, keyRegisterArgs{Name: "key-a", Type: "gpg", Ref: "AAAA"})
	mustRegister(t, keyRegisterArgs{Name: "key-b", Type: "env", Ref: "MY_VAR"})

	result, _, err := handleKeyList(context.Background(), nil, struct{}{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["count"] != float64(2) {
		t.Errorf("expected count=2, got %v", out["count"])
	}
	keys := out["keys"].([]any)
	if len(keys) != 2 {
		t.Errorf("expected 2 keys in array, got %d", len(keys))
	}
}

func TestKeyList_EntryFields(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, keyRegisterArgs{
		Name:        "my-key",
		Type:        "gpg",
		Ref:         "DEADBEEF",
		Description: "test key",
	})

	result, _, err := handleKeyList(context.Background(), nil, struct{}{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	keys := out["keys"].([]any)
	key := keys[0].(map[string]any)

	for _, field := range []string{"name", "type", "ref", "added_at", "description"} {
		if key[field] == nil {
			t.Errorf("expected field %q in key entry", field)
		}
	}
	if key["name"] != "my-key" {
		t.Errorf("expected name=my-key, got %v", key["name"])
	}
	if key["type"] != "gpg" {
		t.Errorf("expected type=gpg, got %v", key["type"])
	}
}

// --- handleKeyRemove ---

func TestKeyRemove_Valid(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, keyRegisterArgs{Name: "my-key", Type: "env", Ref: "MY_VAR"})

	result, _, err := handleKeyRemove(context.Background(), nil, keyRemoveArgs{Name: "my-key"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["action"] != "removed" {
		t.Errorf("expected action=removed, got %v", out["action"])
	}
}

func TestKeyRemove_NotFound(t *testing.T) {
	withTempRegistry(t)

	result, _, err := handleKeyRemove(context.Background(), nil, keyRemoveArgs{Name: "nonexistent"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for missing key")
	}
}

func TestKeyRemove_EmptyName(t *testing.T) {
	withTempRegistry(t)

	result, _, err := handleKeyRemove(context.Background(), nil, keyRemoveArgs{Name: ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for empty name")
	}
}

func TestKeyRemove_RemovedFromDisk(t *testing.T) {
	withTempRegistry(t)

	mustRegister(t, keyRegisterArgs{Name: "my-key", Type: "env", Ref: "MY_VAR"})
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

	mustRegister(t, keyRegisterArgs{Name: "key-a", Type: "env", Ref: "VAR_A"})
	mustRegister(t, keyRegisterArgs{Name: "key-b", Type: "env", Ref: "VAR_B"})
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

// --- end-to-end ---

func TestKeyRegistry_E2E(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)

	// register
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "key_register",
		Arguments: map[string]any{"name": "e2e-key", "type": "env", "ref": "MY_SECRET"},
	})
	if err != nil {
		t.Fatalf("key_register CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("key_register error: %s", res.Content[0].(*mcp.TextContent).Text)
	}

	// list
	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "key_list",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("key_list CallTool: %v", err)
	}
	var listOut map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &listOut); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if listOut["count"] != float64(1) {
		t.Errorf("expected count=1, got %v", listOut["count"])
	}

	// remove
	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "key_remove",
		Arguments: map[string]any{"name": "e2e-key"},
	})
	if err != nil {
		t.Fatalf("key_remove CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("key_remove error: %s", res.Content[0].(*mcp.TextContent).Text)
	}

	// list again -- should be empty
	res, err = cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "key_list",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("key_list (second) CallTool: %v", err)
	}
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &listOut); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if listOut["count"] != float64(0) {
		t.Errorf("expected count=0 after removal, got %v", listOut["count"])
	}
}
