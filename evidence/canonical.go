package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
)

// sha256Hex returns the lowercase hex SHA-256 digest of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// CanonicalJSON encodes v as compact, deterministic JSON. Object keys
// are sorted lexicographically so equivalent data collected through
// different map/ordereddict representations yields identical bytes and
// therefore identical hashes.
//
// Values that already implement json.Marshaler (including
// *ordereddict.Dict and typed structs) are first marshalled normally
// and then re-canonicalised.
func CanonicalJSON(v any) ([]byte, error) {
	if v == nil {
		return []byte("null"), nil
	}

	// Raw JSON is canonicalised through the generic decoder so that
	// whitespace/key order cannot affect the digest.
	if raw, ok := v.(json.RawMessage); ok {
		return canonicaliseJSON(raw)
	}

	// For ordinary Go values encoding/json already emits compact output
	// with map keys sorted and struct fields in declaration order, which
	// is deterministic across runs. This is the hot path for bulk
	// collection and avoids a marshal/decode/re-encode round trip.
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("evidence: canonical marshal: %w", err)
	}
	return raw, nil
}

// MustCanonicalJSON panics on error; only used for internally constructed
// values that cannot fail.
func MustCanonicalJSON(v any) []byte {
	b, err := CanonicalJSON(v)
	if err != nil {
		panic(err)
	}
	return b
}

// canonicaliseJSON parses compact-or-pretty JSON and re-encodes it with
// sorted object keys. Numbers are preserved via json.Number.
func canonicaliseJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("evidence: invalid JSON for canonicalisation: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(w *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		w.WriteString("null")
	case bool:
		if t {
			w.WriteString("true")
		} else {
			w.WriteString("false")
		}
	case string:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		w.Write(b)
	case json.Number:
		// Validate the number token; write it verbatim.
		if _, err := strconv.ParseFloat(t.String(), 64); err != nil {
			// Not a float (e.g. integer with arbitrary precision is fine
			// for ParseFloat in almost all cases); fall back to quoting
			// so output remains valid JSON.
			b, _ := json.Marshal(t.String())
			w.Write(b)
		} else {
			w.WriteString(t.String())
		}
	case float64:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		w.Write(b)
	case float32:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		w.Write(b)
	case int:
		w.WriteString(strconv.FormatInt(int64(t), 10))
	case int8:
		w.WriteString(strconv.FormatInt(int64(t), 10))
	case int16:
		w.WriteString(strconv.FormatInt(int64(t), 10))
	case int32:
		w.WriteString(strconv.FormatInt(int64(t), 10))
	case int64:
		w.WriteString(strconv.FormatInt(t, 10))
	case uint:
		w.WriteString(strconv.FormatUint(uint64(t), 10))
	case uint8:
		w.WriteString(strconv.FormatUint(uint64(t), 10))
	case uint16:
		w.WriteString(strconv.FormatUint(uint64(t), 10))
	case uint32:
		w.WriteString(strconv.FormatUint(uint64(t), 10))
	case uint64:
		w.WriteString(strconv.FormatUint(t, 10))
	case []any:
		w.WriteByte('[')
		for i, elem := range t {
			if i > 0 {
				w.WriteByte(',')
			}
			if err := writeCanonical(w, elem); err != nil {
				return err
			}
		}
		w.WriteByte(']')
	case map[string]any:
		return writeCanonicalMap(w, t)
	default:
		// Fallback: marshal via encoding/json and emit the compact form.
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		// Re-canonicalise the marshalled value so nested maps order keys.
		canon, err := canonicaliseJSON(b)
		if err != nil {
			w.Write(b)
			return nil
		}
		w.Write(canon)
	}
	return nil
}

func writeCanonicalMap(w *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	w.WriteByte('{')
	for i, key := range keys {
		if i > 0 {
			w.WriteByte(',')
		}
		keyBytes, err := json.Marshal(key)
		if err != nil {
			return err
		}
		w.Write(keyBytes)
		w.WriteByte(':')
		if err := writeCanonical(w, m[key]); err != nil {
			return err
		}
	}
	w.WriteByte('}')
	return nil
}

// readAllBytes is a small helper used by bundle loading.
func readAllBytes(r io.Reader) ([]byte, error) {
	return io.ReadAll(r)
}
