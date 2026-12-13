//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

// Windows permissions are ACLs, not mode bits. An explicit Everyone allow
// gives the same untrusted evidence regardless of the file's read-only flag.
func makeUnsafeACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func makeWorldReadable(t *testing.T, path string) { makeUnsafeACL(t, path) }
func makeWorldWritable(t *testing.T, path string) { makeUnsafeACL(t, path) }
