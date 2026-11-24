package sanitise

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// MP4 test helpers

// buildAtom assembles a single MP4 atom: big-endian size + 4-char type + payload.
func buildAtom(typ string, payload []byte) []byte {
	size := 8 + len(payload)
	b := make([]byte, size)
	binary.BigEndian.PutUint32(b[0:], uint32(size))
	copy(b[4:], typ)
	copy(b[8:], payload)
	return b
}

// buildContainer assembles a container atom whose payload is the concatenation
// of its children.
func buildContainer(typ string, children ...[]byte) []byte {
	var body []byte
	for _, c := range children {
		body = append(body, c...)
	}
	return buildAtom(typ, body)
}

// buildFTYP returns a minimal ftyp atom.
func buildFTYP() []byte {
	return buildAtom("ftyp", []byte("mp41\x00\x00\x00\x00"))
}

// buildMVHD returns an mvhd (version 0) atom with the given timestamp value
// written into both creation_time and modification_time.
func buildMVHD(ts uint32) []byte {
	payload := make([]byte, 100) // version(1)+flags(3)+creation(4)+mod(4)+rest
	binary.BigEndian.PutUint32(payload[4:], ts)
	binary.BigEndian.PutUint32(payload[8:], ts)
	return buildAtom("mvhd", payload)
}

// buildTKHD returns a tkhd (version 0) atom with the given timestamp value.
func buildTKHD(ts uint32) []byte {
	payload := make([]byte, 92) // version(1)+flags(3)+creation(4)+mod(4)+rest
	binary.BigEndian.PutUint32(payload[4:], ts)
	binary.BigEndian.PutUint32(payload[8:], ts)
	return buildAtom("tkhd", payload)
}

// buildUDTA returns a udta atom with the given content as payload.
func buildUDTA(content string) []byte {
	return buildAtom("udta", []byte(content))
}

// buildMETA returns a meta atom with the given content as payload.
func buildMETA(content string) []byte {
	return buildAtom("meta", []byte(content))
}

// buildMDAT returns a minimal mdat (media data) atom.
func buildMDAT() []byte {
	return buildAtom("mdat", []byte{0x00, 0x00, 0x01, 0x00})
}

// MP4 tests

func TestStripMP4_RemovesUDTA(t *testing.T) {
	input := append(
		buildFTYP(),
		buildContainer("moov",
			buildMVHD(0),
			buildUDTA("© ExampleDirector\x00"),
		)...,
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "mp4" {
		t.Errorf("expected format mp4, got %q", result.Format)
	}
	if !contains(result.Stripped, "udta") {
		t.Errorf("expected udta in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("ExampleDirector")) {
		t.Error("udta content still present in output")
	}
	// udta space is now a free atom.
	if !bytes.Contains(result.Data, []byte("free")) {
		t.Error("expected free atom where udta was")
	}
}

func TestStripMP4_RemovesMeta(t *testing.T) {
	input := append(
		buildFTYP(),
		buildContainer("moov",
			buildMVHD(0),
			buildMETA("ilst\x00\x00\x00\x14©namExampleTitle"),
		)...,
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "meta") {
		t.Errorf("expected meta in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("ExampleTitle")) {
		t.Error("meta content still present in output")
	}
}

func TestStripMP4_ZerosMVHDTimestamps(t *testing.T) {
	const ts = uint32(0x67B00001)
	tsBytes := []byte{0x67, 0xB0, 0x00, 0x01}

	input := append(buildFTYP(), buildContainer("moov", buildMVHD(ts))...)
	if !bytes.Contains(input, tsBytes) {
		t.Fatal("test setup: timestamp not in input")
	}

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "timestamps") {
		t.Errorf("expected timestamps in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, tsBytes) {
		t.Error("mvhd timestamp bytes still present in output")
	}
}

func TestStripMP4_ZerosTKHDTimestamps(t *testing.T) {
	const ts = uint32(0x67B00002)
	tsBytes := []byte{0x67, 0xB0, 0x00, 0x02}

	input := append(
		buildFTYP(),
		buildContainer("moov",
			buildMVHD(0),
			buildContainer("trak", buildTKHD(ts)),
		)...,
	)
	if !bytes.Contains(input, tsBytes) {
		t.Fatal("test setup: timestamp not in input")
	}

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "timestamps") {
		t.Errorf("expected timestamps in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, tsBytes) {
		t.Error("tkhd timestamp bytes still present in output")
	}
}

func TestStripMP4_PreservesVideoData(t *testing.T) {
	mdat := buildMDAT()
	input := append(append(buildFTYP(), buildContainer("moov", buildMVHD(0))...), mdat...)

	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Contains(result.Data, mdat) {
		t.Error("mdat content should be preserved in output")
	}
}

func TestStripMP4_NothingToStrip(t *testing.T) {
	// moov with zero timestamps and no udta/meta.
	input := append(buildFTYP(), buildContainer("moov", buildMVHD(0))...)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected nothing stripped, got %v", result.Stripped)
	}
}

func TestStripMP4_DeduplicatesStrippedLabels(t *testing.T) {
	// Two tracks each with non-zero tkhd timestamps -- "timestamps" should appear once.
	const ts = uint32(0x67B00003)
	input := append(
		buildFTYP(),
		buildContainer("moov",
			buildMVHD(ts),
			buildContainer("trak", buildTKHD(ts)),
			buildContainer("trak", buildTKHD(ts)),
		)...,
	)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	count := 0
	for _, s := range result.Stripped {
		if s == "timestamps" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected timestamps once in stripped, got %d", count)
	}
}

func TestStripMP4_InvalidInput(t *testing.T) {
	// Atom size field claims more bytes than are available.
	bad := []byte{0x00, 0xFF, 0xFF, 0xFF, 'f', 't', 'y', 'p'}
	_, err := Strip(bad)
	if err == nil {
		t.Error("expected error for oversized box")
	}
}
