package sanitise

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TIFF test helpers

// tiffDataStart returns the byte offset where external data begins in a TIFF
// built by buildTIFFLE/buildTIFFBE with IFD at offset 8.
func tiffDataStart(entryCount int) int { return entryCount*12 + 14 }

// buildTIFFLE assembles a little-endian TIFF with IFD at offset 8.
// entries is a slice of 12-byte IFD entry blobs; extData is appended after the IFD.
func buildTIFFLE(entries [][]byte, extData []byte) []byte {
	var buf []byte
	buf = append(buf, 0x49, 0x49, 0x2A, 0x00) // II, magic 42 LE
	buf = append(buf, 0x08, 0x00, 0x00, 0x00) // IFD at offset 8
	n := uint16(len(entries))
	buf = append(buf, byte(n), byte(n>>8))
	for _, e := range entries {
		buf = append(buf, e...)
	}
	buf = append(buf, 0x00, 0x00, 0x00, 0x00) // next IFD = 0
	buf = append(buf, extData...)
	return buf
}

// tiffShortEntry creates a 12-byte TIFF IFD entry with an inline SHORT value (LE).
func tiffShortEntry(tag, val uint16) []byte {
	e := make([]byte, 12)
	binary.LittleEndian.PutUint16(e[0:], tag)
	binary.LittleEndian.PutUint16(e[2:], 3) // SHORT
	binary.LittleEndian.PutUint32(e[4:], 1)
	binary.LittleEndian.PutUint16(e[8:], val)
	return e
}

// tiffLongEntry creates a 12-byte TIFF IFD entry with an inline LONG value (LE).
// Used for sub-IFD pointer tags (ExifIFD, GPS IFD) where the value is an offset.
func tiffLongEntry(tag uint16, val uint32) []byte {
	e := make([]byte, 12)
	binary.LittleEndian.PutUint16(e[0:], tag)
	binary.LittleEndian.PutUint16(e[2:], 4) // LONG
	binary.LittleEndian.PutUint32(e[4:], 1)
	binary.LittleEndian.PutUint32(e[8:], val)
	return e
}

// tiffASCIIEntry creates a 12-byte TIFF IFD entry pointing to external ASCII data (LE),
// plus the null-terminated string bytes to store at extOffset.
func tiffASCIIEntry(tag uint16, text string, extOffset uint32) (entry, data []byte) {
	s := append([]byte(text), 0) // null-terminated
	e := make([]byte, 12)
	binary.LittleEndian.PutUint16(e[0:], tag)
	binary.LittleEndian.PutUint16(e[2:], 2) // ASCII
	binary.LittleEndian.PutUint32(e[4:], uint32(len(s)))
	binary.LittleEndian.PutUint32(e[8:], extOffset)
	return e, s
}

// tiffByteEntry creates a 12-byte TIFF IFD entry pointing to an external BYTE blob (LE).
func tiffByteEntry(tag uint16, blob []byte, extOffset uint32) []byte {
	e := make([]byte, 12)
	binary.LittleEndian.PutUint16(e[0:], tag)
	binary.LittleEndian.PutUint16(e[2:], 1) // BYTE
	binary.LittleEndian.PutUint32(e[4:], uint32(len(blob)))
	binary.LittleEndian.PutUint32(e[8:], extOffset)
	return e
}

// TIFF tests

func TestStripTIFF_RemovesImageDescription(t *testing.T) {
	ds := tiffDataStart(2)
	descEntry, descData := tiffASCIIEntry(270, "Made by ExampleCam", uint32(ds))
	widthEntry := tiffShortEntry(256, 100)

	result, err := Strip(buildTIFFLE([][]byte{descEntry, widthEntry}, descData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "tiff" {
		t.Errorf("expected format tiff, got %q", result.Format)
	}
	if !contains(result.Stripped, "description") {
		t.Errorf("expected description in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("ExampleCam")) {
		t.Error("description content still present in output")
	}
}

func TestStripTIFF_ZerosExternalData(t *testing.T) {
	ds := tiffDataStart(2)
	descEntry, descData := tiffASCIIEntry(270, "MadeWithExampleTool", uint32(ds))
	widthEntry := tiffShortEntry(256, 100)

	result, err := Strip(buildTIFFLE([][]byte{descEntry, widthEntry}, descData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for i := ds; i < ds+len(descData); i++ {
		if result.Data[i] != 0 {
			t.Errorf("byte %d should be zeroed, got 0x%02X", i, result.Data[i])
			break
		}
	}
}

func TestStripTIFF_RemovesDeviceInfo(t *testing.T) {
	ds := tiffDataStart(3)
	makeEntry, makeData := tiffASCIIEntry(271, "ACME", uint32(ds))
	modelEntry, modelData := tiffASCIIEntry(272, "CamX1", uint32(ds+len(makeData)))
	widthEntry := tiffShortEntry(256, 100)
	extData := append(makeData, modelData...)

	result, err := Strip(buildTIFFLE([][]byte{makeEntry, modelEntry, widthEntry}, extData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "device-info") {
		t.Errorf("expected device-info in stripped, got %v", result.Stripped)
	}
	count := 0
	for _, s := range result.Stripped {
		if s == "device-info" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected device-info once in stripped, got %d", count)
	}
}

func TestStripTIFF_RemovesExifIFD(t *testing.T) {
	// ExifIFD (34665) is LONG count=1 = inline; just the pointer is removed.
	ds := tiffDataStart(2)
	exifEntry := tiffLongEntry(34665, uint32(ds)) // fake sub-IFD offset
	widthEntry := tiffShortEntry(256, 100)
	fakeSubIFD := []byte{0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00}

	result, err := Strip(buildTIFFLE([][]byte{exifEntry, widthEntry}, fakeSubIFD))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "exif") {
		t.Errorf("expected exif in stripped, got %v", result.Stripped)
	}
}

func TestStripTIFF_RemovesGPSIFD(t *testing.T) {
	ds := tiffDataStart(2)
	gpsEntry := tiffLongEntry(34853, uint32(ds))
	widthEntry := tiffShortEntry(256, 100)
	fakeGPSData := []byte{0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00}

	result, err := Strip(buildTIFFLE([][]byte{gpsEntry, widthEntry}, fakeGPSData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "gps") {
		t.Errorf("expected gps in stripped, got %v", result.Stripped)
	}
}

func TestStripTIFF_RemovesXMP(t *testing.T) {
	xmpContent := []byte("<?xpacket begin=''>some xmp data<?xpacket end='r'?>")
	ds := tiffDataStart(2)
	xmpEntry := tiffByteEntry(700, xmpContent, uint32(ds))
	widthEntry := tiffShortEntry(256, 100)

	result, err := Strip(buildTIFFLE([][]byte{xmpEntry, widthEntry}, xmpContent))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "xmp") {
		t.Errorf("expected xmp in stripped, got %v", result.Stripped)
	}
	if bytes.Contains(result.Data, []byte("xpacket")) {
		t.Error("XMP content still present in output")
	}
}

func TestStripTIFF_PreservesImageTags(t *testing.T) {
	widthEntry := tiffShortEntry(256, 640)
	heightEntry := tiffShortEntry(257, 480)

	result, err := Strip(buildTIFFLE([][]byte{widthEntry, heightEntry}, nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected nothing stripped, got %v", result.Stripped)
	}
	// Tag 256 (ImageWidth) entry must still be present.
	if !bytes.Contains(result.Data, []byte{0x00, 0x01, 0x03, 0x00}) {
		t.Error("ImageWidth tag should be preserved in output")
	}
}

func TestStripTIFF_NothingToStrip(t *testing.T) {
	widthEntry := tiffShortEntry(256, 100)
	result, err := Strip(buildTIFFLE([][]byte{widthEntry}, nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected no stripped items, got %v", result.Stripped)
	}
}

func TestStripTIFF_DeduplicatesStrippedLabels(t *testing.T) {
	ds := tiffDataStart(3)
	makeEntry, makeData := tiffASCIIEntry(271, "ACME", uint32(ds))
	modelEntry, modelData := tiffASCIIEntry(272, "Cam", uint32(ds+len(makeData)))
	hostEntry, hostData := tiffASCIIEntry(316, "laptop.local", uint32(ds+len(makeData)+len(modelData)))
	extData := append(append(makeData, modelData...), hostData...)

	result, err := Strip(buildTIFFLE([][]byte{makeEntry, modelEntry, hostEntry}, extData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	count := 0
	for _, s := range result.Stripped {
		if s == "device-info" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected device-info once in stripped, got %d", count)
	}
}

func TestStripTIFF_BigEndian(t *testing.T) {
	// Build a minimal big-endian TIFF: header + 1 entry (ImageWidth=100) + no metadata.
	var buf []byte
	buf = append(buf, 0x4D, 0x4D) // MM
	buf = append(buf, 0x00, 0x2A) // magic 42 BE
	buf = append(buf, 0x00, 0x00, 0x00, 0x08) // IFD at offset 8
	buf = append(buf, 0x00, 0x01) // 1 entry
	// Tag 256 (ImageWidth), SHORT, count=1, value=100
	buf = append(buf, 0x01, 0x00) // tag 256 BE
	buf = append(buf, 0x00, 0x03) // SHORT
	buf = append(buf, 0x00, 0x00, 0x00, 0x01) // count=1
	buf = append(buf, 0x00, 0x64, 0x00, 0x00) // value=100
	buf = append(buf, 0x00, 0x00, 0x00, 0x00) // next IFD=0

	result, err := Strip(buf)
	if err != nil {
		t.Fatalf("unexpected error for big-endian TIFF: %v", err)
	}
	if result.Format != "tiff" {
		t.Errorf("expected format tiff, got %q", result.Format)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected nothing stripped, got %v", result.Stripped)
	}
}

func TestStripTIFF_InvalidInput(t *testing.T) {
	// Valid header bytes but IFD offset points past end of file.
	bad := []byte{0x49, 0x49, 0x2A, 0x00, 0xFF, 0xFF, 0x00, 0x00}
	_, err := Strip(bad)
	if err == nil {
		t.Error("expected error for out-of-bounds IFD offset")
	}
}
