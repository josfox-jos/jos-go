// Package jos implements the official Go SDK and reference primitives for .jos
// (JSON Operating System): RFC 8785 JCS canonicalization, SHA-256 content-addressed
// sealing (art_<hex>), structural 2.0 validation, and hash-chained ledger verification.
package jos

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Version is the semantic version of the josfox.cloud/jos Go SDK.
const Version = "0.1.2"

var validKinds = map[string]bool{
	"atom": true, "flow": true, "service": true, "persona": true,
	"template": true, "crystal": true, "directory": true, "engine": true,
}

// CanonicalizeJCS serializes an arbitrary JSON-compatible value according to RFC 8785 (JCS).
func CanonicalizeJCS(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJCS(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJCS(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return errors.New("jos: non-finite number in JCS")
		}
		if f == 0 {
			buf.WriteString("0")
			return nil
		}
		buf.WriteString(formatNumber(f))
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return errors.New("jos: non-finite float in JCS")
		}
		if x == 0 {
			buf.WriteString("0")
			return nil
		}
		buf.WriteString(formatNumber(x))
	case int:
		if x > 9007199254740992 || x < -9007199254740992 {
			return errors.New("jos: integer outside exact binary64 range")
		}
		buf.WriteString(formatNumber(float64(x)))
	case int64:
		if x > 9007199254740992 || x < -9007199254740992 {
			return errors.New("jos: integer outside exact binary64 range")
		}
		buf.WriteString(formatNumber(float64(x)))
	case string:
		return writeJCSString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCS(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := utf16.Encode([]rune(keys[i])), utf16.Encode([]rune(keys[j]))
			for k := 0; k < len(a) && k < len(b); k++ {
				if a[k] != b[k] {
					return a[k] < b[k]
				}
			}
			return len(a) < len(b)
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeJCS(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return writeJCS(buf, generic)
	}
	return nil
}

func writeJCSString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("jos: invalid UTF-8")
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			buf.WriteByte('\\')
			buf.WriteRune(r)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func formatNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	if math.Abs(f) >= 1e-6 && math.Abs(f) < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	i := strings.IndexByte(s, 'e')
	e, _ := strconv.Atoi(s[i+1:])
	return s[:i] + fmt.Sprintf("e%+d", e)
}

// Parse reads one UTF-8 JSON object, rejecting duplicate names and lone surrogate
// escapes before encoding/json can replace or discard information.
func Parse(raw []byte) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("jos: invalid UTF-8")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) || raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return nil, errors.New("jos: incomplete unicode escape")
		}
		n, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return nil, err
		}
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return nil, errors.New("jos: lone low surrogate")
		}
		if n >= 0xd800 && n <= 0xdbff {
			if i+6 >= len(raw) || string(raw[i+1:i+3]) != `\u` {
				return nil, errors.New("jos: lone high surrogate")
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return nil, errors.New("jos: invalid surrogate pair")
			}
			i += 6
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := readValue(d)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("jos: trailing JSON content")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("jos: expected object")
	}
	return obj, nil
}

func readValue(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := t.(json.Delim); ok {
		switch delim {
		case '{':
			obj := map[string]any{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, err
				}
				key, ok := k.(string)
				if !ok {
					return nil, errors.New("jos: invalid member name")
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("jos: duplicate member %q", key)
				}
				v, err := readValue(d)
				if err != nil {
					return nil, err
				}
				obj[key] = v
			}
			_, err := d.Token()
			return obj, err
		case '[':
			arr := []any{}
			for d.More() {
				v, err := readValue(d)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			_, err := d.Token()
			return arr, err
		default:
			return nil, errors.New("jos: unexpected delimiter")
		}
	}
	return t, nil
}

// ComputeIntegrityHash computes the canonical .jos 2.0 SHA-256 digest ("sha256:<hex>") and artifact ID ("art_<hex>").
func ComputeIntegrityHash(doc map[string]any) (hash string, artID string, err error) {
	clone := make(map[string]any, len(doc)+1)
	for k, v := range doc {
		clone[k] = v
	}
	if orig, ok := doc["integrity"].(map[string]any); ok {
		integ := map[string]any{"hash": "", "signature": ""}
		for k, v := range orig {
			integ[k] = v
		}
		integ["hash"] = ""
		integ["signature"] = ""
		clone["integrity"] = integ
	}
	canon, err := CanonicalizeJCS(clone)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(canon)
	hexStr := hex.EncodeToString(sum[:])
	return "sha256:" + hexStr, "art_" + hexStr, nil
}

// Seal sets integrity.hash on a .jos document in-place and returns the sealed JSON bytes and artifact ID.
func Seal(doc map[string]any) ([]byte, string, error) {
	if doc == nil {
		return nil, "", errors.New("jos: expected object")
	}
	if _, exists := doc["integrity"]; !exists {
		doc["integrity"] = map[string]any{}
	}
	h, art, err := ComputeIntegrityHash(doc)
	if err != nil {
		return nil, "", err
	}
	integ, ok := doc["integrity"].(map[string]any)
	if !ok {
		integ = map[string]any{}
	}
	integ["hash"] = h
	doc["integrity"] = integ
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return append(out, '\n'), art, nil
}

// Verify checks structural .jos 2.0 validity and verifies integrity.hash if declared.
func Verify(raw []byte) (artID string, err error) {
	doc, err := Parse(raw)
	if err != nil {
		return "", fmt.Errorf("jos: invalid JSON: %w", err)
	}
	hdr, ok := doc["jos"].(map[string]any)
	if !ok {
		return "", errors.New("jos: missing jos header")
	}
	ver, _ := hdr["version"].(string)
	if !regexp.MustCompile(`^2\.[0-9]+\.[0-9]+$`).MatchString(ver) {
		return "", fmt.Errorf("jos: invalid jos.version %q", ver)
	}
	if kind, ok := hdr["kind"].(string); !ok || !validKinds[kind] {
		return "", fmt.Errorf("jos: unknown jos.kind %q", kind)
	}
	meta, ok := doc["meta"].(map[string]any)
	if !ok {
		return "", errors.New("jos: missing meta object")
	}
	if name, _ := meta["name"].(string); strings.TrimSpace(name) == "" {
		return "", errors.New("jos: missing meta.name")
	}
	expectedHash, art, err := ComputeIntegrityHash(doc)
	if err != nil {
		return "", err
	}
	if integ, ok := doc["integrity"].(map[string]any); ok {
		if declared, _ := integ["hash"].(string); declared != "" && declared != expectedHash {
			return "", fmt.Errorf("jos: integrity mismatch: declared %s != computed %s", declared, expectedHash)
		}
	}
	return art, nil
}
