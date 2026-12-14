//go:build !windows

package reviewer

import "syscall"

const nonblock = syscall.O_NONBLOCK | syscall.O_NOCTTY
