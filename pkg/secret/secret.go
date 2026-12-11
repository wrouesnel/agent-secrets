// Package secret holds secret values in a wrapper that refuses to print itself.
package secret

import "encoding/base64"

// Value is a secret byte string. Its String, GoString and MarshalJSON methods
// never reveal the content, so a Value that ends up in a log line or a JSON
// response by mistake shows as "[secret]".
type Value struct {
	b []byte
}

// New wraps b. The Value owns b from then on.
func New(b []byte) Value { return Value{b: b} }

// FromString wraps a copy of s.
func FromString(s string) Value { return Value{b: []byte(s)} }

// Bytes returns the underlying bytes. Callers must not keep them past Wipe.
func (v Value) Bytes() []byte { return v.b }

// Reveal returns the value as a string. Use it only where the value is
// deliberately handed on: a child's environment, a file, a protocol answer.
func (v Value) Reveal() string { return string(v.b) }

// Len is the value's length in bytes.
func (v Value) Len() int { return len(v.b) }

// IsZero reports whether the value is empty.
func (v Value) IsZero() bool { return len(v.b) == 0 }

// Wipe overwrites the bytes with zeros.
func (v *Value) Wipe() {
	for i := range v.b {
		v.b[i] = 0
	}
	v.b = nil
}

// DecodeBase64 returns the standard- or URL-base64 decoding of the value.
func (v Value) DecodeBase64() (Value, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		out := make([]byte, enc.DecodedLen(len(v.b)))
		n, err := enc.Decode(out, trimSpace(v.b))
		if err == nil {
			return New(out[:n]), nil
		}
	}
	return Value{}, errNotBase64
}

func trimSpace(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			out = append(out, c)
		}
	}
	return out
}

type constErr string

func (e constErr) Error() string { return string(e) }

const errNotBase64 = constErr("value is not valid base64")

func (v Value) String() string   { return "[secret]" }
func (v Value) GoString() string { return "secret.Value{[secret]}" }

// MarshalJSON hides the value.
func (v Value) MarshalJSON() ([]byte, error) { return []byte(`"[secret]"`), nil }

// MarshalText hides the value.
func (v Value) MarshalText() ([]byte, error) { return []byte("[secret]"), nil }

// Fields is a set of named values for one credential.
type Fields map[string]Value

// Wipe wipes every value.
func (f Fields) Wipe() {
	for k, v := range f {
		v.Wipe()
		delete(f, k)
	}
}
