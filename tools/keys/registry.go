package keys

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"
)

var validKeyName = regexp.MustCompile(`^[a-zA-Z0-9_\-]{1,64}$`)

var validKeyTypes = map[string]bool{
	"gpg":       true,
	"ssh-agent": true,
	"keychain":  true,
	"env":       true,
}

type keyEntry struct {
	Type        string `yaml:"type"`
	Ref         string `yaml:"ref"`
	Description string `yaml:"description,omitempty"`
	AddedAt     string `yaml:"added_at"`
}

type keyRegistry struct {
	Keys map[string]keyEntry `yaml:"keys"`
}

type keyRegisterArgs struct {
	Name        string `json:"name"                  jsonschema:"friendly name for the key (alphanumeric, hyphens, underscores; max 64 chars)"`
	Type        string `json:"type"                  jsonschema:"key reference type: gpg, ssh-agent, keychain, or env"`
	Ref         string `json:"ref"                   jsonschema:"key reference: GPG fingerprint, ssh-agent label, keychain label, or env var name"`
	Description string `json:"description,omitempty" jsonschema:"optional human-readable description"`
}

type keyRemoveArgs struct {
	Name string `json:"name" jsonschema:"name of the key to remove"`
}

func configPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("could not determine home directory: %w", err)
	}
	return filepath.Join(home, ".config", "mcp-cypher-kit", "keys.yaml"), nil
}

func loadRegistry() (keyRegistry, error) {
	path, err := configPath()
	if err != nil {
		return keyRegistry{}, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return keyRegistry{Keys: map[string]keyEntry{}}, nil
	}
	if err != nil {
		return keyRegistry{}, fmt.Errorf("could not read key registry: %w", err)
	}
	var reg keyRegistry
	if err := yaml.Unmarshal(data, &reg); err != nil {
		return keyRegistry{}, fmt.Errorf("key registry is corrupt: %w", err)
	}
	if reg.Keys == nil {
		reg.Keys = map[string]keyEntry{}
	}
	return reg, nil
}

func saveRegistry(reg keyRegistry) error {
	path, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("could not create config directory: %w", err)
	}
	data, err := yaml.Marshal(reg)
	if err != nil {
		return fmt.Errorf("could not serialise key registry: %w", err)
	}
	return os.WriteFile(path, data, 0o600)
}

func handleKeyRegister(_ context.Context, _ *mcp.CallToolRequest, args keyRegisterArgs) (*mcp.CallToolResult, any, error) {
	if !validKeyName.MatchString(args.Name) {
		return toolhelp.ErrResult("name must be 1-64 characters using only letters, numbers, hyphens, and underscores")
	}
	if !validKeyTypes[args.Type] {
		return toolhelp.ErrResult(fmt.Sprintf("unknown type %q: use gpg, ssh-agent, keychain, or env", args.Type))
	}
	if args.Ref == "" {
		return toolhelp.ErrResult("ref must not be empty")
	}

	reg, err := loadRegistry()
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	_, existed := reg.Keys[args.Name]
	reg.Keys[args.Name] = keyEntry{
		Type:        args.Type,
		Ref:         args.Ref,
		Description: args.Description,
		AddedAt:     time.Now().UTC().Format(time.RFC3339),
	}

	if err := saveRegistry(reg); err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not save key registry: %v", err))
	}

	action := "registered"
	if existed {
		action = "updated"
	}
	return toolhelp.TextResult(map[string]any{
		"name":   args.Name,
		"type":   args.Type,
		"ref":    args.Ref,
		"action": action,
	})
}

func handleKeyList(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	reg, err := loadRegistry()
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	keys := make([]map[string]any, 0, len(reg.Keys))
	for name, entry := range reg.Keys {
		k := map[string]any{
			"name":     name,
			"type":     entry.Type,
			"ref":      entry.Ref,
			"added_at": entry.AddedAt,
		}
		if entry.Description != "" {
			k["description"] = entry.Description
		}
		keys = append(keys, k)
	}

	return toolhelp.TextResult(map[string]any{
		"keys":  keys,
		"count": len(keys),
	})
}

func handleKeyRemove(_ context.Context, _ *mcp.CallToolRequest, args keyRemoveArgs) (*mcp.CallToolResult, any, error) {
	if args.Name == "" {
		return toolhelp.ErrResult("name must not be empty")
	}

	reg, err := loadRegistry()
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	if _, ok := reg.Keys[args.Name]; !ok {
		return toolhelp.ErrResult(fmt.Sprintf("no key registered with name %q", args.Name))
	}

	delete(reg.Keys, args.Name)

	if err := saveRegistry(reg); err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not save key registry: %v", err))
	}

	return toolhelp.TextResult(map[string]any{
		"name":   args.Name,
		"action": "removed",
	})
}

func registerKeyRegistry(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_register",
		Description: "Register a named key reference in the local key registry (~/.config/mcp-cypher-kit/keys.yaml). Supports gpg (GPG fingerprint), ssh-agent (label), keychain (macOS/system keychain label), and env (environment variable name). If the name already exists it is overwritten.",
	}, handleKeyRegister)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_list",
		Description: "List all key references registered in the local key registry.",
	}, handleKeyList)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_remove",
		Description: "Remove a named key reference from the local key registry.",
	}, handleKeyRemove)
}
