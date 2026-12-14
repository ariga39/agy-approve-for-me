package main

import (
	"crypto/rand"
	"path/filepath"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"golang.org/x/sys/windows"
)

// Synthetic paths appear in reviewer input. Never fall back to a profile
// directory. EvalSymlinks needs list access denied under Windows Temp.
func fixtureHome() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	path := filepath.Join(base, "approval-"+rand.Text())
	if err := evidence.MkdirPrivate(path); err != nil {
		return "", err
	}
	return path, nil
}
