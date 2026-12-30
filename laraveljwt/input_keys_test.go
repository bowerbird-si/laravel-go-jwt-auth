package laraveljwt

import (
	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"slices"
	"testing"
)

func TestParserInputKeys(t *testing.T) {
	got := parserInputKeys([]RequestParser{InputSource{Key: "access"}, &QueryString{Key: "auth"}, WrapCoreParser(jwtauth.InputSource{Key: "other"}), InputSource{Key: "access"}})
	if !slices.Equal(got, []string{"token", "access", "auth", "other"}) {
		t.Fatal(got)
	}
}
