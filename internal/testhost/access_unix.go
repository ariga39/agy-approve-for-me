//go:build !windows

package testhost

import "os"

func Share(path string, writable bool) error {
	if writable {
		return os.Chmod(path, 0666)
	}
	return os.Chmod(path, 0644)
}
