package sanitise

import (
	"bytes"
	"testing"
)

// MP3 test helpers

// buildID3v2 returns a minimal ID3v2.3 tag: 10-byte header + payload.
// The synchsafe size field encodes len(payload).
func buildID3v2(payload []byte) []byte {
	size := uint32(len(payload))
	tag := []byte{
		'I', 'D', '3',
		0x03, 0x00, // version 2.3, revision 0
		0x00,       // flags
		byte((size >> 21) & 0x7F),
		byte((size >> 14) & 0x7F),
		byte((size >> 7) & 0x7F),
		byte(size & 0x7F),
	}
	return append(tag, payload...)
}

// buildID3v1 returns a 128-byte ID3v1 tag with the given title and artist.
func buildID3v1(title, artist string) []byte {
	tag := make([]byte, 128)
	copy(tag[0:3], "TAG")
	copy(tag[3:33], title)   // title: 30 bytes
	copy(tag[33:63], artist) // artist: 30 bytes
	return tag
}

// mp3Frames returns placeholder MP3 audio frame bytes.
func mp3Frames() []byte {
	return []byte{0xFF, 0xFB, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00}
}

// MP3 tests

func TestStripMP3_RemovesID3v2(t *testing.T) {
	payload := []byte("TIT2\x00\x00\x00\x0d\x00\x00\x00ExampleSong")
	input := append(buildID3v2(payload), mp3Frames()...)

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "mp3" {
		t.Errorf("expected format mp3, got %q", result.Format)
	}
	if !contains(result.Stripped, "id3v2") {
		t.Errorf("expected id3v2 in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("ExampleSong")) {
		t.Error("ID3v2 content still present in output")
	}
	if !bytes.Equal(result.Data, mp3Frames()) {
		t.Error("audio frame data should be preserved unchanged")
	}
}

func TestStripMP3_RemovesID3v1(t *testing.T) {
	input := append(mp3Frames(), buildID3v1("Example Title", "Example Artist")...)

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "mp3" {
		t.Errorf("expected format mp3, got %q", result.Format)
	}
	if !contains(result.Stripped, "id3v1") {
		t.Errorf("expected id3v1 in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("Example Title")) {
		t.Error("ID3v1 content still present in output")
	}
	if !bytes.Equal(result.Data, mp3Frames()) {
		t.Error("audio frame data should be preserved unchanged")
	}
}

func TestStripMP3_RemovesBothTags(t *testing.T) {
	payload := []byte("TIT2\x00\x00\x00\x0d\x00\x00\x00ExampleSong")
	input := append(buildID3v2(payload), mp3Frames()...)
	input = append(input, buildID3v1("Title", "Artist")...)

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "id3v2") || !contains(result.Stripped, "id3v1") {
		t.Errorf("expected both id3v2 and id3v1 stripped, got %v", result.Stripped)
	}
	if !bytes.Equal(result.Data, mp3Frames()) {
		t.Error("audio frame data should be preserved unchanged")
	}
}

func TestStripMP3_EmptyPayloadID3v2(t *testing.T) {
	// ID3v2 tag with no frames inside (payload size = 0).
	input := append(buildID3v2(nil), mp3Frames()...)

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "id3v2") {
		t.Errorf("expected id3v2 in stripped, got %v", result.Stripped)
	}
}

func TestStripMP3_ID3v2ExtendsBeoyondFile(t *testing.T) {
	// Header claims tag body = 1000 bytes but file is only 10 bytes.
	bad := buildID3v2(make([]byte, 1000))[:10]
	_, err := Strip(bad)
	if err == nil {
		t.Error("expected error for truncated ID3v2 tag")
	}
}

func TestStripMP3_ID3v2LargePayload(t *testing.T) {
	// 300-byte payload -- verifies synchsafe decoding handles multi-byte sizes.
	payload := make([]byte, 300)
	for i := range payload {
		payload[i] = 0xAA
	}
	input := append(buildID3v2(payload), mp3Frames()...)

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(result.Data, mp3Frames()) {
		t.Errorf("expected audio frames only, got %d bytes", len(result.Data))
	}
}
