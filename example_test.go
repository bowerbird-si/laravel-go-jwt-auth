package jwtauth_test

import (
	"context"
	"fmt"

	"github.com/bowerbird-si/laravel-go-jwt-auth"
)

type exampleAccount string

func (a exampleAccount) JWTIdentifier() string { return string(a) }
func (exampleAccount) JWTCustomClaims() map[string]any {
	return map[string]any{"role": "reader"}
}
func (exampleAccount) JWTSubjectModel() string { return "App\\Models\\Account" }

func Example() {
	secret, err := jwtauth.GenerateSecret(0)
	if err != nil {
		panic(err)
	}
	cfg := jwtauth.DefaultConfig()
	cfg.Keys, err = jwtauth.NewSymmetricKeySet(cfg.Algorithm, []byte(secret))
	if err != nil {
		panic(err)
	}
	manager, err := jwtauth.NewManager(cfg)
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	token, err := manager.Issue(ctx, exampleAccount("account-42"))
	if err != nil {
		panic(err)
	}
	payload, err := manager.Decode(ctx, token.Raw(), jwtauth.WithRequiredSubjectModel("App\\Models\\Account"))
	if err != nil {
		panic(err)
	}
	id, _ := payload.Subject()
	role, _ := payload.GetString("role")
	fmt.Println(id, role)
	// Output: account-42 reader
}
