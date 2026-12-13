//go:build !windows

package main

import (
	"os"
	"testing"
)

// Unix permissions carry the evidence. Group or world read on the config and
// any write bit for the rule file make the file untrusted.
func makeWorldReadable(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
}

func makeWorldWritable(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
}
