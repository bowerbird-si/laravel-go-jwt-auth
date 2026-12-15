package jwtauth

import (
	"errors"
	"fmt"
)

var (
	// ErrTokenInvalid is the Go equivalent of TokenInvalidException.
	ErrTokenInvalid = errors.New("token is invalid")
	// ErrTokenExpired is the Go equivalent of TokenExpiredException.
	ErrTokenExpired = errors.New("token has expired")
	// ErrTokenRefreshExpired is the TokenExpiredException for a closed refresh window.
	ErrTokenRefreshExpired = classifiedError{"token refresh window has expired", ErrTokenExpired}
	// ErrTokenNotYetValid is the TokenInvalidException for a future nbf claim.
	ErrTokenNotYetValid = classifiedError{"token is not yet valid", ErrTokenInvalid}
	// ErrTokenIssuedInFuture is the TokenInvalidException for a future iat claim.
	ErrTokenIssuedInFuture = classifiedError{"token was issued in the future", ErrTokenInvalid}
	// ErrTokenBlacklisted is the Go equivalent of TokenBlacklistedException.
	ErrTokenBlacklisted = errors.New("token is blacklisted")
	// ErrTokenAbsent is the JWTException for a missing token.
	ErrTokenAbsent = errors.New("token is absent")
	// ErrInvalidClaim is the Go equivalent of InvalidClaimException.
	ErrInvalidClaim = classifiedError{"token has an invalid claim", ErrTokenInvalid}
	// ErrInvalidAlgorithm reports an unsupported signing algorithm.
	ErrInvalidAlgorithm = errors.New("invalid signing algorithm")
	// ErrInvalidConfig reports invalid package configuration.
	ErrInvalidConfig = errors.New("invalid configuration")
	// ErrBlacklistDisabled is the JWTException for invalidation with the blacklist disabled.
	ErrBlacklistDisabled = errors.New("blacklist is disabled")
	// ErrSubjectMismatch reports a failed JWT::checkSubjectModel check.
	ErrSubjectMismatch = classifiedError{"token subject model mismatch", ErrTokenInvalid}
	// ErrUserNotDefined is the Go equivalent of UserNotDefinedException.
	ErrUserNotDefined = errors.New("user is not defined")
	// ErrStorage reports failure of the blacklist storage provider.
	ErrStorage = errors.New("blacklist storage failed")
)

type classifiedError struct {
	message string
	parent  error
}

func (e classifiedError) Error() string { return e.message }
func (e classifiedError) Unwrap() error { return e.parent }

// Error describes a JWTException with an operation and safe diagnostic details.
// Use only public, non-sensitive text and causes in its fields.
type Error struct {
	// Kind is the category used with errors.Is.
	Kind error
	// Op is a public operation name.
	Op string
	// Message is a diagnostic suitable for logs.
	Message string
	// Cause is an optional underlying error safe to expose to callers.
	Cause error
}

// Error returns the operation and diagnostic without printing the underlying cause.
func (e *Error) Error() string {
	message := e.Message
	if message == "" {
		message = "JWT operation failed"
		if e.Kind != nil {
			message = e.Kind.Error()
		}
	}
	if e.Op == "" {
		return message
	}
	return fmt.Sprintf("%s: %s", e.Op, message)
}

// Unwrap returns the safe underlying cause, or the category when no cause is set.
func (e *Error) Unwrap() error {
	if e.Cause != nil {
		return e.Cause
	}
	return e.Kind
}

// Is reports whether the target matches the category or cause.
func (e *Error) Is(target error) bool {
	return errors.Is(e.Kind, target) || errors.Is(e.Cause, target)
}

func failure(kind error, op, message string) error {
	return &Error{Kind: kind, Op: op, Message: message}
}
