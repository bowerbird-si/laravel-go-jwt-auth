// Package laraveljwt adapts jwtauth to Laravel for Go. It ports the service
// provider, guard, request parsers, middleware, cache storage, and commands
// from php-open-source-saver/jwt-auth v2.10.0.
//
// Prefer Authorization headers. URLs containing JWTs may be recorded by
// proxies or browsers. Query and route parsers are
// available for compatibility. Applications can omit them through Config.Parsers.
//
// A package registration requires valid signing or verification keys. To
// bootstrap keys before installing Package, register SecretCommand and
// GenerateCertsCommand directly in laravel.Options.Commands.
package laraveljwt
