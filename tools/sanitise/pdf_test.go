package sanitise

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/pdfcpu/pdfcpu/pkg/api"
)

// PDF test helpers

func buildMinimalPDF(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n%\xFF\xFF\xFF\xFF\n")

	offsets := map[int]int{}
	writeObj := func(n int, body string) {
		offsets[n] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, "<< /Type /Pages /Count 0 /Kids [] >>")

	xrefOffset := buf.Len()
	buf.WriteString("xref\n0 3\n")
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= 2; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xrefOffset)
	return buf.Bytes()
}

func buildPDFWithInfoFields(t *testing.T) []byte {
	t.Helper()
	base := buildMinimalPDF(t)
	var out bytes.Buffer
	err := api.AddProperties(context.Background(), bytes.NewReader(base), &out, map[string]string{
		"Author":  "Test Author",
		"Title":   "Test Title",
		"Subject": "Test Subject",
		"Creator": "Test Creator",
	}, pdfConf())
	if err != nil {
		t.Fatalf("add properties to build test PDF: %v", err)
	}
	return out.Bytes()
}

func buildPDFWithXMP(t *testing.T) []byte {
	t.Helper()
	// Build a raw PDF with a catalog Metadata stream containing XMP.
	xmp := []byte(`<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator><rdf:Seq><rdf:li>Test</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`)

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n%\xFF\xFF\xFF\xFF\n")

	offsets := map[int]int{}
	writeObj := func(n int, body string) {
		offsets[n] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", n, body)
	}

	// XMP metadata stream (obj 3)
	offsets[3] = buf.Len()
	fmt.Fprintf(&buf, "3 0 obj\n<< /Type /Metadata /Subtype /XML /Length %d >>\nstream\n", len(xmp))
	buf.Write(xmp)
	buf.WriteString("\nendstream\nendobj\n")

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R /Metadata 3 0 R >>")
	writeObj(2, "<< /Type /Pages /Count 0 /Kids [] >>")

	xrefOffset := buf.Len()
	buf.WriteString("xref\n0 4\n")
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= 3; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xrefOffset)
	return buf.Bytes()
}

// PDF tests

func TestStripPDF_RemovesInfoDictFields(t *testing.T) {
	input := buildPDFWithInfoFields(t)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "pdf" {
		t.Errorf("expected format pdf, got %q", result.Format)
	}
	if !contains(result.Stripped, "info-dict") {
		t.Errorf("expected info-dict in stripped, got %v", result.Stripped)
	}

	// Re-parse the stripped PDF and verify fields are gone.
	ctx, err := api.ReadValidateAndOptimize(context.Background(), bytes.NewReader(result.Data), pdfConf(), nil)
	if err != nil {
		t.Fatalf("re-parse stripped PDF: %v", err)
	}
	for field, got := range map[string]string{
		"Author":  ctx.Author,
		"Title":   ctx.Title,
		"Subject": ctx.Subject,
		"Creator": ctx.Creator,
	} {
		if got != "" {
			t.Errorf("%s not stripped, got %q", field, got)
		}
	}
}

func TestStripPDF_RemovesXMP(t *testing.T) {
	input := buildPDFWithXMP(t)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contains(result.Stripped, "xmp") {
		t.Errorf("expected xmp in stripped, got %v", result.Stripped)
	}

	// Verify no XMP stream in stripped output.
	ctx, err := api.ReadValidateAndOptimize(context.Background(), bytes.NewReader(result.Data), pdfConf(), nil)
	if err != nil {
		t.Fatalf("re-parse stripped PDF: %v", err)
	}
	rootDict, err := ctx.Catalog()
	if err != nil {
		t.Fatalf("get catalog: %v", err)
	}
	if _, found := rootDict.Find("Metadata"); found {
		t.Error("XMP Metadata stream still present after strip")
	}
}

func TestStripPDF_NothingToStrip(t *testing.T) {
	input := buildMinimalPDF(t)
	result, err := Strip(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Format != "pdf" {
		t.Errorf("expected format pdf, got %q", result.Format)
	}
	// pdfcpu always writes Producer/CreationDate/ModDate; no user-supplied fields.
	if contains(result.Stripped, "info-dict") {
		t.Errorf("expected no info-dict in stripped for clean PDF, got %v", result.Stripped)
	}
	if contains(result.Stripped, "xmp") {
		t.Errorf("expected no xmp in stripped for clean PDF, got %v", result.Stripped)
	}
}

func TestStripPDF_InvalidInput(t *testing.T) {
	_, err := Strip([]byte("%PDF-1.7\ngarbage"))
	if err == nil {
		t.Error("expected error for invalid PDF input")
	}
}

func TestStripPDF_DeduplicatesStrippedLabels(t *testing.T) {
	// A PDF with both Info dict fields and XMP should list each label once.
	// Use the XMP base PDF and then add Info dict properties on top.
	base := buildPDFWithXMP(t)
	var out bytes.Buffer
	if err := api.AddProperties(context.Background(), bytes.NewReader(base), &out, map[string]string{
		"Author": "Test Author",
		"Title":  "Test Title",
	}, pdfConf()); err != nil {
		t.Fatalf("add properties: %v", err)
	}
	result, err := Strip(out.Bytes())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, label := range []string{"info-dict", "xmp"} {
		count := 0
		for _, s := range result.Stripped {
			if s == label {
				count++
			}
		}
		if count != 1 {
			t.Errorf("expected %q to appear once in stripped, got %d", label, count)
		}
	}
}
