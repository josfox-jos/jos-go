package jos_test

import (
	"encoding/json"
	"josfox.cloud/jos"
	"testing"
)

func TestCanonicalInterop(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{1e-6, "0.000001"}, {1e-7, "1e-7"}, {1e20, "100000000000000000000"},
		{1e21, "1e+21"}, {json.Number("1e-9"), "1e-9"},
		{"\u2028\u2029", "\"\u2028\u2029\""},
		{map[string]any{"\ue000": 1, "\U00010000": 2}, "{\"\U00010000\":2,\"\ue000\":1}"},
	}
	for _, c := range cases {
		got, err := jos.CanonicalizeJCS(c.value)
		if err != nil || string(got) != c.want {
			t.Errorf("canonical %v: got %s (%v), want %s", c.value, got, err, c.want)
		}
	}
}

func TestVerifyRejectsAmbiguousJSON(t *testing.T) {
	for _, raw := range []string{
		`{"jos":{"version":"2.0.0","kind":"atom"},"meta":{"name":"a","name":"b"}}`,
		`{"jos":{"version":"2.0.0","kind":"atom"},"meta":{"name":"a"}} {}`,
		`{"jos":{"version":"x.y.z","kind":"atom"},"meta":{"name":"a"}}`,
		`{"jos":{"version":"2.0.0","kind":"atom"},"meta":{"name":"\ud800"}}`,
	} {
		if _, err := jos.Verify([]byte(raw)); err == nil {
			t.Errorf("accepted invalid input: %s", raw)
		}
	}
}
