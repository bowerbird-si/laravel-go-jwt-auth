// Package conformtest loads the pinned PHP fixtures for Go conformance tests.
package conformtest

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type Fields map[string]any

type Case struct {
	ID   string
	Kind string
	In   Fields
	Want Fields
}

type suite struct {
	Schema     int
	Now        int64
	BaseClaims Fields `json:"base_claims"`
	Cases      []Fields
}

func Decode(t testing.TB, data []byte, target any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	OK(t, decoder.Decode(target))
}

func Load(t testing.TB, path string, target any) {
	t.Helper()
	data, err := os.ReadFile(path)
	OK(t, err)
	Decode(t, data, target)
}

// Run pairs the fixture and input rows by ID and checks the manifest and run counts.
func Run(t *testing.T, dataDir, file string, exercise func(*testing.T, Case, time.Time, Fields)) {
	t.Helper()
	var in, want suite
	var manifest struct {
		Files map[string]int
	}
	Load(t, filepath.Join(dataDir, "cases", file), &in)
	Load(t, filepath.Join(dataDir, "conformance", file), &want)
	Load(t, filepath.Join(dataDir, "conformance", "manifest.json"), &manifest)
	Equal(t, "input schema", in.Schema, 1)
	Equal(t, "fixture schema", want.Schema, 1)
	if manifest.Files[file] <= 0 {
		t.Fatalf("no fixture count in manifest for %s", file)
	}
	Equal(t, "fixture count", len(want.Cases), manifest.Files[file])
	Equal(t, "input count", len(in.Cases), len(want.Cases))

	inputs := make(map[string]Fields, len(in.Cases))
	for _, row := range in.Cases {
		id := row.Text("id")
		if _, duplicate := inputs[id]; id == "" || duplicate {
			t.Fatalf("invalid or duplicate input ID %q", id)
		}
		inputs[id] = row
	}
	var executed int
	for _, row := range want.Cases {
		tc := Case{ID: row.Text("id"), Kind: row.Text("kind"), Want: row}
		tc.In = inputs[tc.ID]
		delete(inputs, tc.ID)
		if tc.In == nil {
			t.Fatalf("missing input or duplicate fixture for %q", tc.ID)
		}
		t.Run(tc.ID, func(t *testing.T) {
			executed++
			Equal(t, "case kind", tc.In.Text("kind"), tc.Kind)
			exercise(t, tc, time.Unix(in.Now, 0).UTC(), in.BaseClaims)
		})
	}
	// A slash in -run selects individual subtests. The manifest and input
	// pairing checks still apply to the entire file in that mode.
	if !strings.Contains(flag.Lookup("test.run").Value.String(), "/") {
		Equal(t, "executed case count", executed, len(want.Cases))
	}
	Equal(t, "unpaired inputs", len(inputs), 0)
}

func (f Fields) Text(key string) string {
	value, _ := f[key].(string)
	return value
}

func (f Fields) Int(key string) int64 {
	value, _ := f[key].(json.Number)
	n, _ := value.Int64()
	return n
}

func (f Fields) Bool(key string) bool {
	value, _ := f[key].(bool)
	return value
}

func (f Fields) Object(key string) Fields {
	value, _ := f[key].(map[string]any)
	return value
}

func (f Fields) Strings(key string) []string {
	raw, ok := f[key].([]any)
	if !ok {
		return nil
	}
	values := make([]string, len(raw))
	for i, value := range raw {
		values[i] = value.(string)
	}
	return values
}

func (f Fields) Duration(key string, unit time.Duration) *time.Duration {
	if f[key] == nil {
		return nil
	}
	d := time.Duration(f.Int(key)) * unit
	return &d
}

func (f Fields) Match(t testing.TB, observed Fields) {
	t.Helper()
	for key, got := range observed {
		value, ok := f[key]
		if !ok {
			t.Errorf("fixture is missing field %s", key)
			continue
		}
		Equal(t, key, got, value)
	}
}

// Equal compares JSON values without treating Go's integer and slice types as
// differences from their decoded JSON representations.
func Equal(t testing.TB, field string, got, want any) {
	t.Helper()
	a, err := json.Marshal(got)
	OK(t, err)
	b, err := json.Marshal(want)
	OK(t, err)
	var av, bv any
	Decode(t, a, &av)
	Decode(t, b, &bv)
	if !reflect.DeepEqual(av, bv) {
		t.Errorf("%s = %s, PHP fixture = %s", field, a, b)
	}
}

func OK(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ErrorIs(t testing.TB, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("error = %v, want %v", got, want)
	}
}

func (f Fields) Request() *http.Request {
	method := f.Text("method")
	if method == "" {
		method = http.MethodGet
	}
	query, form := url.Values{}, url.Values{}
	for key, value := range f.Object("query") {
		query.Set(key, value.(string))
	}
	for key, value := range f.Object("body") {
		form.Set(key, value.(string))
	}
	req := httptest.NewRequest(method, "/", bytes.NewBufferString(form.Encode()))
	req.URL.RawQuery = query.Encode()
	if len(form) != 0 {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for key, value := range f.Object("headers") {
		req.Header.Set(key, value.(string))
	}
	// net/http exposes forwarded CGI authorization variables as headers.
	for key, value := range f.Object("server") {
		req.Header.Set(key, value.(string))
	}
	for key, value := range f.Object("cookies") {
		req.AddCookie(&http.Cookie{Name: key, Value: value.(string)})
	}
	for key, value := range f.Object("route_params") {
		req.SetPathValue(key, value.(string))
	}
	return req
}
