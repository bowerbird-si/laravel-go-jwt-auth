package laraveljwt

import (
	"cmp"
	"errors"
	"slices"
	"sync"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

// RequestParser extracts a token from a Laravel request, like PHP's ParserContract.
// Return [jwtauth.ErrTokenAbsent] to allow the next parser to run.
type RequestParser interface {
	Parse(r *web.Request) (string, error)
}

type coreParser struct{ parser jwtauth.RequestParser }

// WrapCoreParser adapts a net/http implementation of PHP's ParserContract.
func WrapCoreParser(p jwtauth.RequestParser) RequestParser { return coreParser{parser: p} }

func (p coreParser) Parse(r *web.Request) (string, error) {
	if p.parser == nil || r == nil {
		return "", jwtauth.ErrTokenAbsent
	}
	return p.parser.Parse(r.Request)
}

// AuthHeaders extracts a bearer token, like PHP's AuthHeaders.
type AuthHeaders jwtauth.AuthHeaders

// Parse reads the authorization header as PHP's AuthHeaders::parse does.
func (p AuthHeaders) Parse(r *web.Request) (string, error) {
	return WrapCoreParser(jwtauth.AuthHeaders(p)).Parse(r)
}

// QueryString extracts a query parameter, like PHP's QueryString.
type QueryString jwtauth.QueryString

// Parse reads the query parameter as PHP's QueryString::parse does.
func (p QueryString) Parse(r *web.Request) (string, error) {
	return WrapCoreParser(jwtauth.QueryString(p)).Parse(r)
}

// InputSource extracts a form or JSON field, like PHP's InputSource.
type InputSource jwtauth.InputSource

// Parse reads the input field as PHP's InputSource::parse does.
func (p InputSource) Parse(r *web.Request) (string, error) {
	return WrapCoreParser(jwtauth.InputSource(p)).Parse(r)
}

// RouteParams extracts a path parameter, like PHP's RouteParams.
type RouteParams struct {
	// Key is the route parameter name, defaulting to "token".
	Key string
}

// Parse reads the bound route parameter as PHP's RouteParams::parse does.
func (p RouteParams) Parse(r *web.Request) (string, error) {
	if r != nil {
		if token := r.PathValue(cmp.Or(p.Key, "token")); token != "" {
			return token, nil
		}
	}
	return "", jwtauth.ErrTokenAbsent
}

// Cookies extracts an optionally encrypted cookie, like PHP's Cookies parser.
type Cookies struct {
	// Key is the cookie name, defaulting to "token".
	Key string
	// Decrypt enables Laravel crypt authentication and decryption of the cookie.
	// Use a cookie that the framework's EncryptCookies has left encrypted.
	Decrypt bool
}

// Parse reads the named cookie as PHP's Cookies::parse does. Duplicate names
// or failed decryption reject the token.
func (p Cookies) Parse(r *web.Request) (string, error) {
	if r == nil {
		return "", jwtauth.ErrTokenAbsent
	}
	key := cmp.Or(p.Key, "token")
	if len(r.Request.CookiesNamed(key)) > 1 {
		return "", jwtauth.ErrTokenInvalid
	}
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == key {
			count++
		}
	}
	if count > 1 {
		return "", jwtauth.ErrTokenInvalid
	}
	cookie, err := r.Cookie(key)
	if err != nil {
		return "", jwtauth.ErrTokenAbsent
	}
	token := cookie.Value
	if p.Decrypt {
		token, err = crypt.DecryptString(r, token)
		if err != nil || token == "" {
			return "", jwtauth.ErrTokenInvalid
		}
	}
	if token == "" {
		return "", jwtauth.ErrTokenAbsent
	}
	return token, nil
}

// Parser is the equivalent of PHP's ordered Parser. Its chain can be read
// while parsers are added. Shared parser implementations must be concurrency-safe.
type Parser struct {
	mu    sync.RWMutex
	chain []RequestParser
}

// NewParser creates PHP's Parser chain for Laravel requests.
func NewParser(parsers ...RequestParser) *Parser {
	return &Parser{chain: slices.Clone(parsers)}
}

// Parse returns the first token, like PHP's Parser::parseToken. An invalid
// credential stops the chain, even if a later source has a valid token.
func (p *Parser) Parse(r *web.Request) (string, error) {
	for _, parser := range p.Parsers() {
		if parser == nil {
			continue
		}
		token, err := parser.Parse(r)
		switch {
		case errors.Is(err, jwtauth.ErrTokenAbsent):
			continue
		case errors.Is(err, jwtauth.ErrStorage):
			return "", jwtauth.ErrStorage
		case errors.Is(err, jwtauth.ErrInvalidConfig):
			return "", jwtauth.ErrInvalidConfig
		case err != nil:
			return "", jwtauth.ErrTokenInvalid
		case token != "":
			return token, nil
		}
	}
	return "", jwtauth.ErrTokenAbsent
}

// HasToken reports whether Parse extracted a token, like PHP's Parser::hasToken.
func (p *Parser) HasToken(r *web.Request) bool {
	_, err := p.Parse(r)
	return err == nil
}

// Add appends parsers, like PHP's Parser::addParser.
func (p *Parser) Add(parsers ...RequestParser) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.chain = append(p.chain, parsers...)
}

// Parsers returns a snapshot of the chain, like PHP's Parser::getChain.
func (p *Parser) Parsers() []RequestParser {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return slices.Clone(p.chain)
}

// DefaultParsers returns the chain installed by PHP's LaravelServiceProvider.
func DefaultParsers(cfg Config) []RequestParser {
	return []RequestParser{AuthHeaders{}, QueryString{}, InputSource{}, RouteParams{},
		Cookies{Key: cfg.CookieKeyName, Decrypt: cfg.DecryptCookies}}
}

// parserInputKeys collects registration-time keys. Custom parsers can expose
// the form and query keys they consume through InputKeys.
func parserInputKeys(parsers []RequestParser) []string {
	keys := []string{"token"}
	add := func(key string) {
		if key != "" && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	for _, parser := range parsers {
		var source any = parser
		if wrapped, ok := parser.(coreParser); ok {
			source = wrapped.parser
		}
		switch p := source.(type) {
		case InputSource:
			add(p.Key)
		case *InputSource:
			if p != nil {
				add(p.Key)
			}
		case QueryString:
			add(p.Key)
		case *QueryString:
			if p != nil {
				add(p.Key)
			}
		case jwtauth.InputSource:
			add(p.Key)
		case *jwtauth.InputSource:
			if p != nil {
				add(p.Key)
			}
		case jwtauth.QueryString:
			add(p.Key)
		case *jwtauth.QueryString:
			if p != nil {
				add(p.Key)
			}
		case interface{ InputKeys() []string }:
			for _, key := range p.InputKeys() {
				add(key)
			}
		}
	}
	return keys
}
