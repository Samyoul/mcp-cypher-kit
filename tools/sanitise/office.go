package sanitise

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// isOffice detects OOXML Office documents (DOCX, XLSX, PPTX).
// All three formats are ZIP archives containing [Content_Types].xml.
func isOffice(data []byte) bool {
	if len(data) < 4 || data[0] != 0x50 || data[1] != 0x4B || data[2] != 0x03 || data[3] != 0x04 {
		return false
	}
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	for _, f := range r.File {
		if f.Name == "[Content_Types].xml" {
			return true
		}
	}
	return false
}

func officeFormat(r *zip.Reader) string {
	for _, f := range r.File {
		switch f.Name {
		case "word/document.xml":
			return "docx"
		case "xl/workbook.xml":
			return "xlsx"
		case "ppt/presentation.xml":
			return "pptx"
		}
	}
	return "office"
}

// xmlClearRule matches a named XML element and reports a human-readable label
// for the metadata category it covers.
type xmlClearRule struct {
	re    *regexp.Regexp
	label string
}

// makeXMLRule builds a rule that matches <tag ...>non-empty content</tag>.
// The tag name may contain a namespace prefix (e.g. "dc:creator").
func makeXMLRule(tag, label string) xmlClearRule {
	escaped := regexp.QuoteMeta(tag)
	return xmlClearRule{
		re:    regexp.MustCompile(`(<` + escaped + `[^>]*>)([^<]+)(</` + escaped + `>)`),
		label: label,
	}
}

// coreXMLRules targets fields in docProps/core.xml.
var coreXMLRules = []xmlClearRule{
	makeXMLRule("dc:creator", "author"),
	makeXMLRule("cp:lastModifiedBy", "author"),
	makeXMLRule("dc:title", "document-properties"),
	makeXMLRule("dc:subject", "document-properties"),
	makeXMLRule("dc:description", "document-properties"),
	makeXMLRule("cp:keywords", "document-properties"),
	makeXMLRule("cp:category", "document-properties"),
	makeXMLRule("cp:revision", "document-properties"),
	makeXMLRule("dcterms:created", "timestamps"),
	makeXMLRule("dcterms:modified", "timestamps"),
	makeXMLRule("cp:lastPrinted", "timestamps"),
}

// appXMLRules targets fields in docProps/app.xml.
var appXMLRules = []xmlClearRule{
	makeXMLRule("Application", "app-info"),
	makeXMLRule("Company", "app-info"),
	makeXMLRule("Manager", "app-info"),
	makeXMLRule("Template", "app-info"),
}

// applyXMLRules replaces the content of matched elements with an empty string
// and returns the labels of categories that had non-empty content.
func applyXMLRules(data []byte, rules []xmlClearRule) ([]byte, []string) {
	result := data
	seen := map[string]bool{}
	var stripped []string
	for _, rule := range rules {
		if subs := rule.re.FindSubmatch(result); subs != nil && len(bytes.TrimSpace(subs[2])) > 0 {
			if !seen[rule.label] {
				stripped = append(stripped, rule.label)
				seen[rule.label] = true
			}
		}
		// $1 = opening tag, $3 = closing tag; $2 (content) is discarded.
		result = rule.re.ReplaceAll(result, []byte("$1$3"))
	}
	return result, stripped
}

// stripOffice sanitises an OOXML document by clearing metadata from
// docProps/core.xml and docProps/app.xml, and removing any embedded thumbnail.
// It returns the sanitised bytes, the detected sub-format, and the list of
// stripped metadata categories.
func stripOffice(data []byte) ([]byte, string, []string, error) {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, "", nil, fmt.Errorf("open ZIP: %w", err)
	}

	format := officeFormat(r)

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)

	seen := map[string]bool{}
	var stripped []string

	addLabel := func(label string) {
		if !seen[label] {
			stripped = append(stripped, label)
			seen[label] = true
		}
	}

	for _, f := range r.File {
		// Remove embedded thumbnails entirely; they may reveal document content.
		if strings.HasPrefix(f.Name, "docProps/thumbnail.") {
			addLabel("thumbnail")
			continue
		}

		rc, err := f.Open()
		if err != nil {
			return nil, "", nil, fmt.Errorf("open %s: %w", f.Name, err)
		}
		content, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, "", nil, fmt.Errorf("read %s: %w", f.Name, err)
		}

		var fileStripped []string
		switch f.Name {
		case "docProps/core.xml":
			content, fileStripped = applyXMLRules(content, coreXMLRules)
		case "docProps/app.xml":
			content, fileStripped = applyXMLRules(content, appXMLRules)
		}
		for _, label := range fileStripped {
			addLabel(label)
		}

		// Copy the original file header to preserve compression method and timestamps.
		header := f.FileHeader
		fw, err := w.CreateHeader(&header)
		if err != nil {
			return nil, "", nil, fmt.Errorf("write %s: %w", f.Name, err)
		}
		if _, err := fw.Write(content); err != nil {
			return nil, "", nil, fmt.Errorf("write content %s: %w", f.Name, err)
		}
	}

	if err := w.Close(); err != nil {
		return nil, "", nil, fmt.Errorf("finalise ZIP: %w", err)
	}

	return buf.Bytes(), format, stripped, nil
}
