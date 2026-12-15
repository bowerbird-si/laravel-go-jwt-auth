package laraveljwt

import (
	"cmp"
	"context"
	"log/slog"
	"regexp"
	"slices"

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
	core, err := cfg.coreConfig()
	if err != nil {
		return err
	}
	if cfg.BlacklistEnabled && cfg.Storage == nil {
		cfg.Storage = NewCacheStorage(WithCacheStore(cfg.CacheStore),
			WithCachePrefix(cmp.Or(cfg.CachePrefix, defaultCachePrefix)))
		core.Storage = cfg.Storage
	}
	core.DefaultIssuer = cmp.Or(cfg.Issuer, app.Config().App.URL)
	manager, err := jwtauth.NewManager(core)
	if err != nil {
		return err
	}
	parsers := cfg.Parsers
	if parsers == nil {
		parsers = DefaultParsers(cfg)
	}
	app.Services(&service{manager: manager, config: cfg.clone(), parser: NewParser(parsers...)})
	app.Commands(&SecretCommand{}, &GenerateCertsCommand{})
	app.Errors(web.Errors{DontFlash: []string{"token"}})
	app.LogHandler(func(next slog.Handler) slog.Handler {
		return requestLogHandler{Handler: next}
	})
	return nil
}

type service struct {
	manager *jwtauth.Manager
	config  Config
	parser  *Parser
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

// From returns the per-application equivalent of PHP's jwt-auth Manager.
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
	return value.payload, ok
}

// TokenFrom retrieves the verified token attached by JWT middleware, like
// PHP's JWT::getToken.
func TokenFrom(ctx context.Context) (jwtauth.Token, bool) {
	value, ok := ctx.Value(credentialsKey{}).(credentials)
	return value.token, ok
}

// The kernel writes the decoded request path in access logs and failure
// reports. Scrub JWTs before they reach the application's log handler.
type requestLogHandler struct{ slog.Handler }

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
	safe := slog.NewRecord(record.Time, record.Level, redactJWTs(record.Message), record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "path" && attr.Value.Kind() == slog.KindString {
			attr.Value = slog.StringValue(redactJWTs(attr.Value.String()))
		}
		safe.AddAttrs(attr)
		return true
	})
	return h.Handler.Handle(ctx, safe)
}

func (h requestLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return requestLogHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h requestLogHandler) WithGroup(name string) slog.Handler {
	return requestLogHandler{Handler: h.Handler.WithGroup(name)}
}
