package keys

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"gopkg.in/yaml.v3"
)

var validKeyName = regexp.MustCompile(`^[a-zA-Z0-9_\-]{1,64}$`)

var validKeyTypes = map[string]bool{
	"gpg":       true,
	"ssh-agent": true,
	"keychain":  true,
	"env":       true,
}

// Entry holds the stored fields for a registered key.
type Entry struct {
	Type        string `yaml:"type"`
	Ref         string `yaml:"ref"`
	Description string `yaml:"description,omitempty"`
	AddedAt     string `yaml:"added_at"`
}

type keyRegistry struct {
	Keys map[string]Entry `yaml:"keys"`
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
		return keyRegistry{Keys: map[string]Entry{}}, nil
	}
	if err != nil {
		return keyRegistry{}, fmt.Errorf("could not read key registry: %w", err)
	}
	var reg keyRegistry
	if err := yaml.Unmarshal(data, &reg); err != nil {
		return keyRegistry{}, fmt.Errorf("key registry is corrupt: %w", err)
	}
	if reg.Keys == nil {
		reg.Keys = map[string]Entry{}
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

// RegisterKey adds or updates a key in the registry. Returns "registered" or "updated".
func RegisterKey(name, keyType, ref, description string) (string, error) {
	if !validKeyName.MatchString(name) {
		return "", fmt.Errorf("name must be 1-64 characters using only letters, numbers, hyphens, and underscores")
	}
	if !validKeyTypes[keyType] {
		return "", fmt.Errorf("unknown type %q: use gpg, ssh-agent, keychain, or env", keyType)
	}
	if ref == "" {
		return "", fmt.Errorf("ref must not be empty")
	}

	reg, err := loadRegistry()
	if err != nil {
		return "", err
	}

	_, existed := reg.Keys[name]
	reg.Keys[name] = Entry{
		Type:        keyType,
		Ref:         ref,
		Description: description,
		AddedAt:     time.Now().UTC().Format(time.RFC3339),
	}

	if err := saveRegistry(reg); err != nil {
		return "", fmt.Errorf("could not save key registry: %v", err)
	}

	if existed {
		return "updated", nil
	}
	return "registered", nil
}

// ListKeys returns a copy of the registry's key map.
func ListKeys() (map[string]Entry, error) {
	reg, err := loadRegistry()
	if err != nil {
		return nil, err
	}
	return reg.Keys, nil
}

// RemoveKey removes a key from the registry by name.
func RemoveKey(name string) error {
	if name == "" {
		return fmt.Errorf("name must not be empty")
	}

	reg, err := loadRegistry()
	if err != nil {
		return err
	}

	if _, ok := reg.Keys[name]; !ok {
		return fmt.Errorf("no key registered with name %q", name)
	}

	delete(reg.Keys, name)

	if err := saveRegistry(reg); err != nil {
		return fmt.Errorf("could not save key registry: %v", err)
	}
	return nil
}
