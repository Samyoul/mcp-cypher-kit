package sanitise

import "testing"

func TestStrip_UnsupportedFormat(t *testing.T) {
	_, err := Strip([]byte{0x00, 0x01, 0x02, 0x03})
	if err == nil {
		t.Error("expected error for unsupported format")
	}
}

// contains is a shared test helper.
func contains(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}
