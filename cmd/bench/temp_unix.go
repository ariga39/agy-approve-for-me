//go:build !windows

package main

import "os"

func fixtureHome() (string, error) {
	return os.MkdirTemp("/tmp", "approval-")
}
