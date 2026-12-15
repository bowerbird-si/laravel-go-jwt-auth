package jwtauth

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAuthHeaders(t *testing.T) {
	for _, test := range []struct {
		name   string
		values []string
		token  string
		err    error
	}{
		{"missing", nil, "", ErrTokenAbsent},
		{"other scheme", []string{"Basic data"}, "", ErrTokenAbsent},
		{"scheme is case insensitive", []string{" bEaReR\ta.b.c "}, "a.b.c", nil},
		{"bearer text in token", []string{"Bearer a.bearer.c"}, "a.bearer.c", nil},
		{"other challenge", []string{"Basic data, bearer a.b.c"}, "a.b.c", nil},
		{"missing token", []string{"Bearer"}, "", ErrTokenInvalid},
		{"ambiguous headers", []string{"Bearer a.b.c", "Bearer d.e.f"}, "", ErrTokenInvalid},
		{"ambiguous challenges", []string{"Bearer a.b.c, Bearer d.e.f"}, "", ErrTokenInvalid},
		{"invalid credential whitespace", []string{"Bearer a.b.c d.e.f"}, "", ErrTokenInvalid},
		{"scheme boundary", []string{"NotBearer a.b.c"}, "", ErrTokenAbsent},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, value := range test.values {
				r.Header.Add("Authorization", value)
			}
			token, err := (AuthHeaders{}).Parse(r)
			if token != test.token || !errors.Is(err, test.err) {
				t.Fatalf("parse returned %v, want %v", err, test.err)
			}
		})
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Auth", "JWT a.b.c")
	r.Header.Set("REDIRECT_HTTP_AUTHORIZATION", "Bearer d.e.f")
	if token, err := (AuthHeaders{Header: "X-Auth", Prefix: "JWT"}).Parse(r); err != nil || token != "a.b.c" {
		t.Fatal("configured header and scheme failed")
	}
	if token, err := (AuthHeaders{}).Parse(r); err != nil || token != "d.e.f" {
		t.Fatal("alternate authorization header failed")
	}
}

func TestQueryStringAndInputSource(t *testing.T) {
	var multipartBody bytes.Buffer
	writer := multipart.NewWriter(&multipartBody)
	if err := writer.WriteField("auth", "a.b.c"); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("upload", "fixture.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, method, contentType, query, body, token string
		limit                                         int64
		err                                           error
	}{
		{name: "query fallback", method: "GET", query: "?auth=a%2Eb%2Ec", token: "a.b.c"},
		{name: "query duplicate", method: "GET", query: "?auth=a.b.c&auth=d.e.f", err: ErrTokenInvalid},
		{name: "query malformed", method: "GET", query: "?auth=%xx", err: ErrTokenInvalid},
		{name: "query missing", method: "GET", err: ErrTokenAbsent},
		{name: "form", method: "POST", contentType: "application/x-www-form-urlencoded", body: "auth=a.b.c", query: "?auth=d.e.f", token: "a.b.c"},
		{name: "form repeated", method: "POST", contentType: "application/x-www-form-urlencoded", body: "auth=a.b.c&auth=d.e.f", err: ErrTokenInvalid},
		{name: "JSON", method: "POST", contentType: "application/json; charset=utf-8", body: `{"auth":"a.b.c"}`, token: "a.b.c"},
		{name: "JSON suffix", method: "PUT", contentType: "application/example+json", body: `{"auth":"a.b.c"}`, token: "a.b.c"},
		{name: "JSON wrong type", method: "POST", contentType: "application/json", body: `{"auth":[]}`, query: "?auth=d.e.f", err: ErrTokenInvalid},
		{name: "JSON invalid", method: "POST", contentType: "application/json", body: `{"auth":`, err: ErrTokenInvalid},
		{name: "JSON duplicate", method: "POST", contentType: "application/json", body: `{"auth":"a.b.c","auth":"d.e.f"}`, err: ErrTokenInvalid},
		{name: "JSON exact limit", method: "POST", contentType: "application/json", body: `{"auth":"a.b.c"}`, limit: 16, token: "a.b.c"},
		{name: "JSON over limit", method: "POST", contentType: "application/json", body: `{"auth":"a.b.c"}`, limit: 6, err: ErrTokenInvalid},
		{name: "JSON no field", method: "POST", contentType: "application/json", body: "{}", query: "?auth=a.b.c", token: "a.b.c"},
		{name: "multipart", method: "POST", contentType: writer.FormDataContentType(), body: multipartBody.String(), token: "a.b.c"},
		{name: "multipart invalid", method: "POST", contentType: "multipart/form-data", body: "malformed", err: ErrTokenInvalid},
		{name: "other content type", method: "POST", contentType: "text/plain", body: "opaque", query: "?auth=a.b.c", token: "a.b.c"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(test.method, "/"+test.query, strings.NewReader(test.body))
			if test.contentType != "" {
				r.Header.Set("Content-Type", test.contentType)
			}
			token, err := (InputSource{Key: "auth", MaxBodyBytes: test.limit}).Parse(r)
			if token != test.token || !errors.Is(err, test.err) {
				t.Fatalf("parse returned %v, want %v", err, test.err)
			}
			restored, err := io.ReadAll(r.Body)
			if err != nil || string(restored) != test.body {
				t.Fatal("request body was not restored")
			}
		})
	}
}

func TestCookiesAndChain(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/?token="+url.QueryEscape("query.token.value"), nil)
	r.Header.Set("Authorization", "Bearer header.token.value")
	r.AddCookie(&http.Cookie{Name: "auth", Value: "cookie.token.value"})
	cookie := Cookies{Key: "auth"}
	if token, err := cookie.Parse(r); err != nil || token != "cookie.token.value" {
		t.Fatal("plain cookie extraction failed")
	}
	cookie.Decrypt = func(encrypted string) (string, error) {
		if encrypted != "cookie.token.value" {
			t.Fatal("unexpected cookie value")
		}
		return "decrypted.token.value", nil
	}
	if token, err := (Chain{cookie, AuthHeaders{}, QueryString{}}).Parse(r); err != nil || token != "decrypted.token.value" {
		t.Fatal("chain did not respect parser priority")
	}
	cookie.Decrypt = func(encrypted string) (string, error) {
		return "", errors.New(encrypted)
	}
	if token, err := (Chain{cookie, AuthHeaders{}, QueryString{}}).Parse(r); token != "" ||
		!errors.Is(err, ErrTokenInvalid) || strings.Contains(err.Error(), "cookie.token.value") {
		t.Fatal("cookie decryption did not fail closed")
	}
	if token, err := (Chain{Cookies{}, AuthHeaders{}, QueryString{}}).Parse(r); err != nil || token != "header.token.value" {
		t.Fatal("missing cookie did not fall through")
	}
	r.Header.Del("Authorization")
	if token, err := (Chain{Cookies{}, AuthHeaders{}, QueryString{}}).Parse(r); err != nil || token != "query.token.value" {
		t.Fatal("missing authorization header did not fall through")
	}
	r.AddCookie(&http.Cookie{Name: "auth", Value: "second.cookie.value"})
	if _, err := cookie.Parse(r); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("duplicate cookie accepted")
	}
	if _, err := (Chain{}).Parse(r); !errors.Is(err, ErrTokenAbsent) {
		t.Fatal("empty chain did not report absent token")
	}
}

func TestStrictAuthHeaders(t *testing.T) {
	for _, tc := range []struct {
		name, header string
		values       []string
		want         error
	}{
		{"authorization", "Authorization", []string{"Bearer tok"}, nil},
		{"CGI fallback", "HTTP_AUTHORIZATION", []string{"Bearer tok"}, ErrTokenAbsent},
		{"redirect fallback", "REDIRECT_HTTP_AUTHORIZATION", []string{"Bearer tok"}, ErrTokenAbsent},
		{"mixed schemes", "Authorization", []string{"Bearer tok, Basic other"}, ErrTokenInvalid},
		{"duplicate header", "Authorization", []string{"Bearer tok", "Basic other"}, ErrTokenInvalid},
		{"incomplete", "Authorization", []string{"Bearer"}, ErrTokenInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, value := range tc.values {
				r.Header.Add(tc.header, value)
			}
			token, err := (AuthHeaders{Strict: true}).Parse(r)
			if !errors.Is(err, tc.want) || (err == nil && token != "tok") {
				t.Fatalf("unexpected authorization result: %v", err)
			}
		})
	}
}
