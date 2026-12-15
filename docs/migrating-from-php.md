# Migrating from PHP

This page lists each php-open-source-saver/jwt-auth call and its Go equivalent, for code moving from PHP.

| PHP | Go |
| --- | --- |

## Differences from PHP

- Revoked tokens return `ErrTokenBlacklisted` whenever the blacklist is enabled. Configure logging in the application.
- Configure JWT keys, user lookup and storage with `KeySet`, `auth.Users` and `Storage`. Use `laraveljwt.New` to load `JWT_*` settings and register JWT services per application.
- The package uses the Go standard library to sign Lcobucci-compatible tokens. The deprecated Namshi provider is omitted.
- `laraveljwt.RouteParams` reads Laravel for Go route parameters. PHP config publishing, Lumen bindings and Octane facade cleanup apply to the PHP framework.
