package main

import (
	"crypto/rand"
	"path/filepath"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"golang.org/x/sys/windows"
)

// Synthetic paths appear in reviewer input. Never fall back to a profile
// directory or inherit the shared temp directory's access list.
func fixtureHome() (string, error) {
	system, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return "", err
	}
	path := filepath.Join(system, "Temp", "approval-"+rand.Text())
	if err := evidence.MkdirPrivate(path); err != nil {
		return "", err
	}
	return path, nil
}
