package jwtauth

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

// RequestParser is the Go equivalent of jwt-auth's HTTP Parser contract.
// Return an empty string or ErrTokenAbsent when this source has no token.
type RequestParser interface {
	Parse(*http.Request) (string, error)
}

// AuthHeaders extracts a token as jwt-auth's AuthHeaders parser does.
// Header and Prefix default to Authorization and Bearer.
type AuthHeaders struct {
	Header string
	Prefix string
	// Strict accepts only a single, complete credential in the configured header.
	Strict bool
}

// Parse reads a case-insensitive scheme followed by a token from the configured header.
func (p AuthHeaders) Parse(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrTokenAbsent
	}
	name, prefix := p.Header, p.Prefix
	if name == "" {
		name = "Authorization"
	}
	if prefix == "" {
		prefix = "Bearer"
	}
	values := r.Header.Values(name)
	if p.Strict {
		switch {
		case len(values) == 0:
			return "", ErrTokenAbsent
		case len(values) != 1 || strings.ContainsAny(values[0], ",\r\n"):
			return "", ErrTokenInvalid
		}
	} else if len(values) == 0 && strings.EqualFold(name, "Authorization") {
		for _, alt := range []string{"HTTP_AUTHORIZATION", "REDIRECT_HTTP_AUTHORIZATION"} {
			if values = r.Header.Values(alt); len(values) != 0 {
				break
			}
		}
	}
	var token string
	for _, header := range values {
		for _, field := range strings.Split(header, ",") {
			field = strings.Trim(field, " \t")
			split := strings.IndexAny(field, " \t")
			if split < 0 {
				if strings.EqualFold(field, prefix) {
					return "", ErrTokenInvalid
				}
				continue
			}
			if !strings.EqualFold(field[:split], prefix) {
				continue
			}
			value := strings.Trim(field[split:], " \t")
			if token != "" || value == "" || strings.ContainsAny(value, " \t\r\n") {
				return "", ErrTokenInvalid
			}
			token = value
		}
	}
	if p.Strict && token == "" {
		return "", ErrTokenInvalid
	}
	return parsedToken(token)
}

// QueryString extracts a jwt-auth QueryString token. Key defaults to "token".
// Tokens in URLs can appear in proxies' access logs and Referer headers.
type QueryString struct{ Key string }

// Parse reads the configured token query parameter.
func (p QueryString) Parse(r *http.Request) (string, error) {
	if r == nil || r.URL == nil {
		return "", ErrTokenAbsent
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	key := parserKey(p.Key)
	if err != nil {
		return "", ErrTokenInvalid
	}
	return singleValue(values[key])
}

// InputSource is the equivalent of jwt-auth's InputSource parser. It reads
// JSON, URL-encoded and multipart input before checking the query string.
// Key defaults to "token". MaxBodyBytes defaults to one MiB.
type InputSource struct {
	Key          string
	MaxBodyBytes int64
}

// Parse reads the configured input field and restores the request body.
func (p InputSource) Parse(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrTokenAbsent
	}
	key := parserKey(p.Key)
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Body == nil || r.Body == http.NoBody {
		return (QueryString{Key: key}).Parse(r)
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil && r.Header.Get("Content-Type") != "" {
		return "", ErrTokenInvalid
	}
	jsonBody := mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
	if !jsonBody && mediaType != "application/x-www-form-urlencoded" && mediaType != "multipart/form-data" {
		return (QueryString{Key: key}).Parse(r)
	}
	limit := p.MaxBodyBytes
	if limit <= 0 {
		limit = 1 << 20
	}
	body := r.Body
	data, err := io.ReadAll(io.LimitReader(body, limit))
	r.Body = &replayedBody{Reader: io.MultiReader(bytes.NewReader(data), body), closer: body}
	if err != nil {
		return "", ErrTokenInvalid
	}
	if int64(len(data)) == limit {
		var extra [1]byte
		n, readErr := io.ReadFull(body, extra[:])
		r.Body = &replayedBody{Reader: io.MultiReader(bytes.NewReader(data), bytes.NewReader(extra[:n]), body), closer: body}
		if n != 0 || !errors.Is(readErr, io.EOF) {
			return "", ErrTokenInvalid
		}
	}
	if len(data) == 0 {
		return (QueryString{Key: key}).Parse(r)
	}
	switch {
	case jsonBody:
		values, ok := decodeObject(data)
		if !ok {
			return "", ErrTokenInvalid
		}
		if v, present := values[key]; present {
			token, ok := v.(string)
			if !ok {
				return "", ErrTokenInvalid
			}
			return parsedToken(token)
		}
	case mediaType == "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(data))
		if err != nil {
			return "", ErrTokenInvalid
		}
		if tokens, present := values[key]; present {
			return singleValue(tokens)
		}
	case mediaType == "multipart/form-data":
		token, err := multipartToken(data, params["boundary"], key)
		if token != "" || err != nil {
			return token, err
		}
	}
	return (QueryString{Key: key}).Parse(r)
}

type replayedBody struct {
	io.Reader
	closer io.Closer
}

func (b *replayedBody) Close() error { return b.closer.Close() }

func multipartToken(data []byte, boundary, key string) (string, error) {
	reader := multipart.NewReader(bytes.NewReader(data), boundary)
	var tokens []string
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", ErrTokenInvalid
		}
		if part.FormName() == key {
			if part.FileName() != "" {
				return "", ErrTokenInvalid
			}
			value, err := io.ReadAll(part)
			if err != nil {
				return "", ErrTokenInvalid
			}
			tokens = append(tokens, string(value))
		}
	}
	if len(tokens) == 0 {
		return "", nil
	}
	return singleValue(tokens)
}

// Cookies extracts a token as jwt-auth's Cookies parser does. Key defaults to
// "token". When Decrypt is configured, its failure terminates the parser chain.
type Cookies struct {
	Key     string
	Decrypt func(string) (string, error)
}

// Parse returns the named cookie, optionally after authenticated decryption.
func (p Cookies) Parse(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrTokenAbsent
	}
	key := parserKey(p.Key)
	cookies := r.CookiesNamed(key)
	if len(cookies) == 0 {
		return "", ErrTokenAbsent
	}
	if len(cookies) != 1 {
		return "", ErrTokenInvalid
	}
	token := cookies[0].Value
	if p.Decrypt != nil {
		var err error
		token, err = p.Decrypt(token)
		if err != nil || token == "" {
			return "", failure(ErrTokenInvalid, "parse cookie", "cookie decryption failed")
		}
	}
	return parsedToken(token)
}

// Chain is the equivalent of the ordered jwt-auth Parser chain.
type Chain []RequestParser

// Parse returns the first token, or stops on any error other than ErrTokenAbsent.
func (chain Chain) Parse(r *http.Request) (string, error) {
	for _, parser := range chain {
		if isNil(parser) {
			continue
		}
		token, err := parser.Parse(r)
		if err != nil && !errors.Is(err, ErrTokenAbsent) {
			return "", err
		}
		if err == nil && token != "" {
			return token, nil
		}
	}
	return "", ErrTokenAbsent
}

// HasToken reports whether any parser in the chain extracts a token, like
// jwt-auth's Parser::hasToken.
func (chain Chain) HasToken(r *http.Request) bool {
	token, err := chain.Parse(r)
	return err == nil && token != ""
}

func parserKey(key string) string {
	if key == "" {
		return "token"
	}
	return key
}

func singleValue(values []string) (string, error) {
	switch len(values) {
	case 0:
		return "", ErrTokenAbsent
	case 1:
		return parsedToken(values[0])
	default:
		return "", ErrTokenInvalid
	}
}

func parsedToken(value string) (string, error) {
	if value == "" {
		return "", ErrTokenAbsent
	}
	return value, nil
}
