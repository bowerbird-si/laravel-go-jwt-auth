package jwtauth

import (
	"crypto/rand"
	"reflect"
	"time"
)

// Version is the version of this module.
const Version = "0.1.0"

const redacted = "[REDACTED]"

// DurationPtr returns a pointer to a duration for nullable JWT settings.
func DurationPtr(d time.Duration) *time.Duration { return &d }

// Minutes converts the minute units used by jwt-auth's ttl and refresh_ttl settings.
func Minutes(n int) *time.Duration { return DurationPtr(time.Duration(n) * time.Minute) }

func copyDuration(d *time.Duration) *time.Duration {
	if d == nil {
		return nil
	}
	return DurationPtr(*d)
}

func randomAlphanumeric(length int) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, length)
	var buf [64]byte
	for n := 0; n < length; {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", err
		}
		for _, b := range buf {
			// Discard the incomplete range so every character is equally likely.
			if b >= 248 {
				continue
			}
			out[n] = alphabet[int(b)%len(alphabet)]
			n++
			if n == length {
				break
			}
		}
	}
	return string(out), nil
}

func isNil(value any) bool {
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}
