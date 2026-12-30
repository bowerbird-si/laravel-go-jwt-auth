package laraveljwt_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	jwt "github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt"
	"github.com/joho/godotenv"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestSecretCommand(t *testing.T) {
	opts := baseOptions(t, jwt.New())
	c := laraveltest.New(t, opts)
	path := filepath.Join(t.TempDir(), ".env")
	result := c.CommandArgs([]string{"jwt:secret", "--show", "--env", path}).AssertSuccessful()
	if len(strings.TrimSpace(result.Stdout)) != 64 {
		t.Fatal("show did not write a 64-character secret")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("show edited dotenv")
	}
	c.CommandArgs([]string{"jwt:secret", "--env", path}).AssertSuccessful()
	mode(t, path, 0o600)
	env := dotenv(t, path)
	original := env["JWT_SECRET"]
	if len(original) != 64 || env["JWT_ALGO"] != "HS256" {
		t.Fatal("dotenv does not contain the generated secret and algorithm")
	}
	c.CommandArgs([]string{"jwt:secret", "--always-no", "--env", path}).AssertSuccessful()
	c.CommandArgs([]string{"jwt:secret", "--no-interaction", "--env", path}).AssertFailed()
	if dotenv(t, path)["JWT_SECRET"] != original {
		t.Fatal("command overwrote secret without confirmation")
	}
	c.CommandArgs([]string{"jwt:secret", "-f", "--env", path}).AssertSuccessful()
	if replacement := dotenv(t, path)["JWT_SECRET"]; len(replacement) != 64 || replacement == original {
		t.Fatal("forced secret generation did not rotate the secret")
	}
}

func TestGenerateCertsCommand(t *testing.T) {
	opts := baseOptions(t, jwt.New())
	c := laraveltest.New(t, opts)
	for _, tc := range []struct{ family, sha, algorithm string }{
		{"rsa", "384", "RS384"}, {"ec", "256", "ES256"}, {"ed25519", "512", "EdDSA"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "certs with spaces")
			path := filepath.Join(filepath.Dir(dir), ".env")
			// A quoted multiline value may contain text that looks like an env assignment.
			if err := os.WriteFile(path, []byte("# Keep this comment\nOTHER='line\nJWT_ALGO=example'\nJWT_ALGO=HS256\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			passphrase := secret(t)
			args := []string{"jwt:generate-certs", "--algo", tc.family, "--sha", tc.sha,
				"--dir", dir, "--env", path, "--passphrase", passphrase}
			result := c.CommandArgs(args)
			if result.Code != 0 || strings.Contains(result.Stderr+result.Stdout, passphrase) {
				t.Fatal("certificate command failed or exposed the passphrase")
			}
			env := dotenv(t, path)
			if env["JWT_ALGO"] != tc.algorithm || env["JWT_PASSPHRASE"] != passphrase ||
				env["OTHER"] != "line\nJWT_ALGO=example" {
				t.Fatal("dotenv update lost values")
			}
			private := strings.TrimPrefix(env["JWT_PRIVATE_KEY"], "file://")
			public := strings.TrimPrefix(env["JWT_PUBLIC_KEY"], "file://")
			mode(t, private, 0o600)
			mode(t, public, 0o644)
			mode(t, path, 0o600)
			cfg := jwt.DefaultConfig()
			cfg.Algorithm = jwtauth.Algorithm(env["JWT_ALGO"])
			cfg.PrivateKey, cfg.PublicKey = env["JWT_PRIVATE_KEY"], env["JWT_PUBLIC_KEY"]
			cfg.Passphrase = jwtauth.NewSecret([]byte(env["JWT_PASSPHRASE"]))
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(public)
			if err != nil {
				t.Fatal("could not read public test key")
			}
			result = c.CommandArgs(args)
			if result.Code == 0 || strings.Contains(result.Stderr+result.Stdout, passphrase) {
				t.Fatal("certificate command overwrote keys without force or exposed the passphrase")
			}
			if unchanged, err := os.ReadFile(public); err != nil || string(unchanged) != string(before) {
				t.Fatal("unforced execution changed the public key")
			}
			if tc.family == "ed25519" {
				if result := c.CommandArgs(append(args, "--force")); result.Code != 0 {
					t.Fatal("forced certificate replacement failed")
				}
				if after, err := os.ReadFile(public); err != nil || string(after) == string(before) {
					t.Fatal("forced execution did not rotate the public key")
				}
				if err := cfg.Validate(); err != nil {
					t.Fatal("forced replacement did not leave matching keys")
				}
			}
		})
	}
}

func dotenv(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := godotenv.Read(path)
	if err != nil {
		t.Fatal("could not parse test dotenv file")
	}
	return data
}

func mode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != want {
		t.Fatalf("file mode differs from %04o", want)
	}
}

func TestUnconfiguredJWTServiceFailsClosed(t *testing.T) {
	opts := baseOptions(t, jwt.New())
	guard := jwt.NewGuard[account]()
	opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		unreachable := func(*web.Request) *web.Response {
			t.Error("JWT middleware called the handler without keys")
			return web.Text("unexpected")
		}
		route.Get("/authenticate", unreachable).Middleware(jwt.Authenticate[account]{})
		route.Get("/check", unreachable).Middleware(jwt.Check[account]{})
		route.Get("/refresh", unreachable).Middleware(jwt.RefreshToken{})
		route.Get("/renew", unreachable).Middleware(jwt.AuthenticateAndRenew[account]{})
	}
	app := laraveltest.New(t, opts)
	if jwt.From(app.Context()) != nil {
		t.Fatal("unconfigured registration installed a manager")
	}
	if _, err := guard.FromUser(app.Context(), &account{}); !errors.Is(err, jwtauth.ErrInvalidConfig) {
		t.Fatalf("unconfigured issuance returned %v", err)
	}
	for _, path := range []string{"/authenticate", "/refresh", "/renew"} {
		app.Get(path).AssertStatus(401)
	}
	app.Get("/check").AssertStatus(500)
}

func TestEmptyConfiguredKeyringFailsStartup(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  func(*jwt.Config)
	}{
		{
			name: "empty VerificationKeyring",
			opt: func(cfg *jwt.Config) {
				cfg.Algorithm = jwtauth.ES256
				cfg.VerificationKeyring = map[string]any{}
			},
		},
		{
			name: "empty VerificationKeyringPEM",
			opt: func(cfg *jwt.Config) {
				cfg.Algorithm = jwtauth.ES256
				cfg.VerificationKeyringPEM = map[string][]byte{}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOptions(t, jwt.New(tc.opt))
			if _, err := laravel.New(opts); !errors.Is(err, jwtauth.ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig at startup, got %v", err)
			}
		})
	}
}

func TestGenerateCertsWithoutDotenv(t *testing.T) {
	app := laraveltest.New(t, baseOptions(t, jwt.New()))
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte(secret(t)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.CommandArgs([]string{"jwt:generate-certs", "--algo", "ed25519", "--dir", dir, "--env", path, "--passphrase-file", pass}).AssertSuccessful()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected dotenv creation")
	}
	mode(t, filepath.Join(dir, "jwt-ed25519-2048-private.pem"), 0600)
	mode(t, filepath.Join(dir, "jwt-ed25519-2048-public.pem"), 0644)
}
