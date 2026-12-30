package laraveljwt

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	laravel "go.laravel.com"
	"go.laravel.com/web"
)

// Package installs jwt-auth into Laravel for Go, like PHP's
// LaravelServiceProvider. Each registration builds an independent service.
type Package struct {
	configure []func(*Config)
}

var _ laravel.Package = (*Package)(nil)

// New constructs the jwt-auth service provider. Callbacks run in order after
// reading JWT_* environment variables. See [Config] and [DefaultConfig].
func New(configure ...func(*Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs and validates the jwt-auth service, like PHP's
// LaravelServiceProvider::register and LaravelServiceProvider::boot.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := DefaultConfig()
	if err := cfg.readFrom(app.Env()); err != nil {
		return err
	}
	if app.Env().Err() != nil {
		return errEnvironment
	}
	if p != nil {
		for _, change := range p.configure {
			if change != nil {
				change(&cfg)
			}
		}
	}
	cfg.BasePath = cmp.Or(cfg.BasePath, app.Config().App.BasePath)
	core, err := cfg.coreSettings()
	if err != nil {
		return err
	}
	if cfg.BlacklistEnabled && cfg.Storage == nil {
		cfg.Storage = NewCacheStorage(WithCacheStore(cfg.CacheStore),
			WithCachePrefix(cmp.Or(cfg.CachePrefix, defaultCachePrefix)))
		core.Storage = cfg.Storage
	}
	svc := &service{initErr: jwtauth.ErrInvalidConfig}
	if cfg.hasKeyMaterial() {
		core.Keys, err = cfg.keys()
		if err != nil {
			return err
		}
		core.DefaultIssuer = cmp.Or(cfg.Issuer, app.Config().App.URL)
		svc.manager, err = jwtauth.NewManager(core)
		if err != nil {
			return err
		}
		svc.initErr = nil
	}
	parsers := cfg.Parsers
	if parsers == nil {
		parsers = DefaultParsers(cfg)
	}
	svc.config, svc.parser = cfg.clone(), NewParser(parsers...)
	app.Services(svc)
	app.Commands(&SecretCommand{}, &GenerateCertsCommand{})
	app.Errors(web.Errors{DontFlash: parserInputKeys(parsers)})
	app.Middleware(func(m *laravel.Middleware) {
		m.Global.Prepend(web.MiddlewareFunc(retainLogRequest))
	})
	app.LogHandler(func(next slog.Handler) slog.Handler {
		return requestLogHandler{Handler: next, parser: svc.parser}
	})
	return nil
}

type service struct {
	manager *jwtauth.Manager
	initErr error
	config  Config
	parser  *Parser
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

// From returns the per-application equivalent of PHP's jwt-auth Manager.
// It returns nil until key material is configured.
func From(ctx context.Context) *jwtauth.Manager { return serviceFrom(ctx).manager }

// ConfigFrom returns a snapshot of the application's jwt.php settings.
func ConfigFrom(ctx context.Context) Config { return serviceFrom(ctx).config.clone() }

// ParserFrom returns the parser installed by PHP's LaravelServiceProvider.
func ParserFrom(ctx context.Context) *Parser { return serviceFrom(ctx).parser }

type credentialsKey struct{}

type credentials struct {
	payload *jwtauth.Payload
	token   jwtauth.Token
}

// PayloadFrom retrieves the verified payload attached by JWT middleware, like
// PHP's JWT::getPayload.
func PayloadFrom(ctx context.Context) (*jwtauth.Payload, bool) {
	value, ok := ctx.Value(credentialsKey{}).(credentials)
	return value.payload, ok && value.payload != nil
}

// TokenFrom retrieves the verified token attached by JWT middleware, like
// PHP's JWT::getToken.
func TokenFrom(ctx context.Context) (jwtauth.Token, bool) {
	value, ok := ctx.Value(credentialsKey{}).(credentials)
	return value.token, ok && value.token.Raw() != ""
}

// The kernel writes the decoded request path in access logs and failure
// reports. Scrub JWTs before they reach the application's log handler.
type logRequestKey struct{}

func retainLogRequest(r *web.Request, next web.Next) *web.Response {
	// Keep the kernel's request visible to its logger after routing populates
	// PathValue. The kernel owns this request copy.
	request := r.Request
	*request = *request.WithContext(context.WithValue(request.Context(), logRequestKey{}, request))
	return next(r)
}

type requestLogHandler struct {
	slog.Handler
	parser *Parser
}

var compactJWT = regexp.MustCompile(`[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)

func redactJWTs(text string) string {
	return compactJWT.ReplaceAllStringFunc(text, func(candidate string) string {
		if looksLikeJWT(candidate) {
			return "[redacted]"
		}
		return candidate
	})
}

func (h requestLogHandler) Handle(ctx context.Context, record slog.Record) error {
	if web.RequestID(ctx) == "" {
		return h.Handler.Handle(ctx, record)
	}
	var path, safePath string
	if r, ok := ctx.Value(logRequestKey{}).(*http.Request); ok {
		path = r.URL.Path
		safePath = path
		for _, parser := range h.parser.Parsers() {
			var key string
			switch parser := parser.(type) {
			case RouteParams:
				key = cmp.Or(parser.Key, "token")
			case *RouteParams:
				if parser != nil {
					key = cmp.Or(parser.Key, "token")
				}
			}
			if key != "" {
				if value := r.PathValue(key); value != "" {
					safePath = strings.ReplaceAll(safePath, value, "[redacted]")
				}
			}
		}
	}
	scrub := func(value string) string {
		if path != "" && path != safePath {
			value = strings.ReplaceAll(value, path, safePath)
		}
		return redactJWTs(value)
	}
	safe := slog.NewRecord(record.Time, record.Level, scrub(record.Message), record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "path" && attr.Value.Kind() == slog.KindString {
			attr.Value = slog.StringValue(scrub(attr.Value.String()))
		}
		safe.AddAttrs(attr)
		return true
	})
	return h.Handler.Handle(ctx, safe)
}

func (h requestLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.Handler = h.Handler.WithAttrs(attrs)
	return h
}

func (h requestLogHandler) WithGroup(name string) slog.Handler {
	h.Handler = h.Handler.WithGroup(name)
	return h
}
