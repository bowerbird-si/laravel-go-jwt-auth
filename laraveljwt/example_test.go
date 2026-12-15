package laraveljwt_test

import (
	"fmt"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	jwt "github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func ExampleNew() {
	// Generate a synthetic secret for this example. Applications can load
	// JWT_SECRET from their environment instead.
	secret, err := jwtauth.GenerateSecret(64)
	if err != nil {
		panic(err)
	}
	options := laravel.Options{
		Env:      config.NewEnv(map[string]string{"JWT_SECRET": secret}),
		Packages: []laravel.Package{jwt.New()},
		Routes: laravel.Routes{
			API: func(routes *routing.Router, _ *config.Config) {
				routes.Get("/profile", func(r *web.Request) *web.Response {
					payload, _ := jwt.PayloadFrom(r)
					subject, _ := payload.Subject()
					return web.Text(subject)
				}).Middleware(jwt.Authenticate[account]{})
			},
		},
	}
	fmt.Println(len(options.Packages))
	// Output: 1
}
