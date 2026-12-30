//go:build unix

package laraveljwt

import "syscall"

const nonblock = syscall.O_NONBLOCK
