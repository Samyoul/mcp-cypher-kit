package sanitise

import (
	"archive/zip"
	"bytes"
	"testing"
)

// Office test helpers

const minimalContentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`

const coreXMLWithMetadata = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:title>Secret Project</dc:title>
  <dc:subject>Confidential</dc:subject>
  <dc:creator>Alice Smith</dc:creator>
  <cp:keywords>budget, q4</cp:keywords>
  <dc:description>Internal use only</dc:description>
  <cp:lastModifiedBy>Bob Jones</cp:lastModifiedBy>
  <cp:revision>12</cp:revision>
  <dcterms:created xsi:type="dcterms:W3CDTF">2024-01-15T09:00:00Z</dcterms:created>
  <dcterms:modified xsi:type="dcterms:W3CDTF">2024-11-20T16:30:00Z</dcterms:modified>
  <cp:category>Finance</cp:category>
</cp:coreProperties>`

const appXMLWithMetadata = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>Microsoft Office Word</Application>
  <Company>Acme Corp</Company>
  <Manager>Carol Director</Manager>
  <Template>Normal.dotm</Template>
  <DocSecurity>0</DocSecurity>
</Properties>`

const coreXMLEmpty = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:creator></dc:creator>
  <dcterms:created xsi:type="dcterms:W3CDTF"></dcterms:created>
</cp:coreProperties>`

func buildOfficeZIP(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		fw, err := w.Create(name)
		if err != nil {
			t.Fatalf("create ZIP entry %s: %v", name, err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatalf("write ZIP entry %s: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close ZIP: %v", err)
	}
	return buf.Bytes()
}

func buildDOCX(t *testing.T, coreXML, appXML string) []byte {
	t.Helper()
	files := map[string]string{
		"[Content_Types].xml": minimalContentTypes,
		"word/document.xml":   `<w:document/>`,
	}
	if coreXML != "" {
		files["docProps/core.xml"] = coreXML
	}
	if appXML != "" {
		files["docProps/app.xml"] = appXML
	}
	return buildOfficeZIP(t, files)
}

func readZIPFile(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open ZIP: %v", err)
	}
	for _, f := range r.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open %s: %v", name, err)
			}
			defer rc.Close()
			var buf bytes.Buffer
			if _, err := buf.ReadFrom(rc); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
			return buf.Bytes()
		}
	}
	return nil
}

func zipHasFile(data []byte, name string) bool {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	for _, f := range r.File {
		if f.Name == name {
			return true
		}
	}
	return false
}

// Office tests

func TestStripOffice_DetectsDOCX(t *testing.T) {
	input := buildDOCX(t, "", "")
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "docx" {
		t.Errorf("expected format docx, got %q", result.Format)
	}
}

func TestStripOffice_DetectsXLSX(t *testing.T) {
	input := buildOfficeZIP(t, map[string]string{
		"[Content_Types].xml": minimalContentTypes,
		"xl/workbook.xml":     `<workbook/>`,
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "xlsx" {
		t.Errorf("expected format xlsx, got %q", result.Format)
	}
}

func TestStripOffice_DetectsPPTX(t *testing.T) {
	input := buildOfficeZIP(t, map[string]string{
		"[Content_Types].xml":  minimalContentTypes,
		"ppt/presentation.xml": `<presentation/>`,
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "pptx" {
		t.Errorf("expected format pptx, got %q", result.Format)
	}
}

func TestStripOffice_RemovesCoreProperties(t *testing.T) {
	input := buildDOCX(t, coreXMLWithMetadata, "")
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, label := range []string{"author", "document-properties", "timestamps"} {
		if !contains(result.Stripped, label) {
			t.Errorf("expected %q in stripped, got %v", label, result.Stripped)
		}
	}

	core := string(readZIPFile(t, result.Data, "docProps/core.xml"))
	for _, content := range []string{"Alice Smith", "Bob Jones", "Secret Project", "Confidential", "budget, q4", "Internal use only", "Finance", "12", "2024-01-15", "2024-11-20"} {
		if bytes.Contains([]byte(core), []byte(content)) {
			t.Errorf("core.xml still contains %q after stripping", content)
		}
	}
}

func TestStripOffice_RemovesAppProperties(t *testing.T) {
	input := buildDOCX(t, "", appXMLWithMetadata)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "app-info") {
		t.Errorf("expected app-info in stripped, got %v", result.Stripped)
	}

	app := string(readZIPFile(t, result.Data, "docProps/app.xml"))
	for _, content := range []string{"Microsoft Office Word", "Acme Corp", "Carol Director", "Normal.dotm"} {
		if bytes.Contains([]byte(app), []byte(content)) {
			t.Errorf("app.xml still contains %q after stripping", content)
		}
	}
	// Non-metadata fields should be preserved.
	if !bytes.Contains([]byte(app), []byte("DocSecurity")) {
		t.Error("app.xml should preserve non-metadata field DocSecurity")
	}
}

func TestStripOffice_RemovesThumbnail(t *testing.T) {
	input := buildOfficeZIP(t, map[string]string{
		"[Content_Types].xml":        minimalContentTypes,
		"word/document.xml":          `<w:document/>`,
		"docProps/thumbnail.jpeg":    "\xFF\xD8fake-thumbnail",
	})
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "thumbnail") {
		t.Errorf("expected thumbnail in stripped, got %v", result.Stripped)
	}
	if zipHasFile(result.Data, "docProps/thumbnail.jpeg") {
		t.Error("thumbnail still present in output")
	}
}

func TestStripOffice_PreservesOtherFiles(t *testing.T) {
	input := buildDOCX(t, coreXMLWithMetadata, appXMLWithMetadata)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !zipHasFile(result.Data, "[Content_Types].xml") {
		t.Error("[Content_Types].xml should be preserved")
	}
	if !zipHasFile(result.Data, "word/document.xml") {
		t.Error("word/document.xml should be preserved")
	}
}

func TestStripOffice_NothingToStrip(t *testing.T) {
	input := buildDOCX(t, coreXMLEmpty, "")
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Stripped) != 0 {
		t.Errorf("expected no stripped items for empty metadata, got %v", result.Stripped)
	}
}

func TestStripOffice_DeduplicatesStrippedLabels(t *testing.T) {
	input := buildDOCX(t, coreXMLWithMetadata, appXMLWithMetadata)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, label := range []string{"author", "document-properties", "timestamps", "app-info"} {
		count := 0
		for _, s := range result.Stripped {
			if s == label {
				count++
			}
		}
		if count != 1 {
			t.Errorf("expected %q once in stripped, got %d", label, count)
		}
	}
}

func TestStripOffice_InvalidInput(t *testing.T) {
	// Valid ZIP magic but not OOXML falls through to unsupported format.
	_, err := Strip([]byte{0x50, 0x4B, 0x03, 0x04, 0x00})
	if err == nil {
		t.Error("expected error for non-OOXML ZIP")
	}
}
