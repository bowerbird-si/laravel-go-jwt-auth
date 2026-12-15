# laravel-go-jwt-auth

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-jwt-auth/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-jwt-auth/actions/workflows/ci.yml) [![status: pre-release](https://img.shields.io/badge/status-pre--release-orange?style=flat)](#status-and-licence) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://github.com/bowerbird-si/laravel-go-jwt-auth/blob/main/docs/index.md) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20112%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE)
<!-- /kit:badges -->

Go port of [`php-open-source-saver/jwt-auth`](https://github.com/PHP-Open-Source-Saver/jwt-auth): JWT authentication guard, claims, blacklist, and token parsers.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

**Status:** in development, not released yet.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-jwt-auth
```

```go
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
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [php-open-source-saver/jwt-auth](https://github.com/PHP-Open-Source-Saver/jwt-auth) 2.10.0 (commit `d0089327dc53`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 56 | 51 | 5 | 0 | 112 | 2026-12-15 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-jwt-auth/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- With the blacklist enabled, revoked tokens always return `ErrTokenBlacklisted`. Applications control logging.
- Laravel for Go configures JWT keys, users and storage through typed Go APIs. It reads `JWT_*` environment variables and registers services per application.
- JWT signing uses the Go standard library with Lcobucci-compatible tokens. The legacy Namshi provider is omitted.
- Route parameters come from Laravel for Go. Lumen bindings, PHP config publishing and Octane facade cleanup are PHP framework features.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-jwt-auth/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-jwt-auth` | `go.laravel.com` v0.3.0 | v0.3.0 | v0.3.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
43 tests · 112 PHP fixtures · 6 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-jwt-auth`](https://github.com/bowerbird-si/laravel-rust-jwt-auth): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [php-open-source-saver/jwt-auth](https://github.com/PHP-Open-Source-Saver/jwt-auth). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
