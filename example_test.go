package jwtauth_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-jwt-auth"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(jwtauth.Version != "")
	// Output: true
}
