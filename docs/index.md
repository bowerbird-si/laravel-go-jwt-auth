# laravel-go-jwt-auth

Go port of [`php-open-source-saver/jwt-auth`](https://github.com/PHP-Open-Source-Saver/jwt-auth) v2.10.0 on `lcobucci/jwt` 5.7.0 for Go and Laravel for Go.

The module splits into two packages:

- `github.com/bowerbird-si/laravel-go-jwt-auth` (`package jwtauth`): a framework-free, Go standard-library-only JWT core for signing, verification, claim validation, refresh rotation, blacklisting, and HTTP token parsing.
- `github.com/bowerbird-si/laravel-go-jwt-auth/laraveljwt`: the Laravel for Go v0.4.0 adapter providing `laraveljwt.Package`, `Guard[U]`, `auth.Via` integration, middleware, cache-backed blacklist storage, and console commands.

## Reading order

| If you want to... | Read |
| --- | --- |
| Install the package and authenticate your first route | [Getting started](getting-started.md) |
| Configure keys, algorithms, TTLs, parsers, and cache storage | [Configuration](configuration.md) |
| Copy complete login, rotation, cookie, and core recipes | [Cookbook](cookbook.md) |
| Migrate an existing PHP `jwt-auth` app to Go | [Migrating from PHP](migrating-from-php.md) |
| Review trust boundaries, key limits, and hardening details | [Security](security.md) |
| Diagnose validation, blacklist, or key-loading errors | [Troubleshooting](troubleshooting.md) |

Community package, not affiliated with Laravel.
