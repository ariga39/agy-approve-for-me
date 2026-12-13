//go:build windows

package main

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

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

func TestWindowsReparsePointDenied(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("reparse target reached the provider") })
	shared := filepath.Join(f.home, "shared")
	if err := os.MkdirAll(shared, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "public.txt"), []byte("public"), 0600); err != nil {
		t.Fatal(err)
	}
	makeDirLink(t, shared, filepath.Join(f.home, "link"))
	d := invoke(t, f.home, f.input("read_file", `{"Path":"link/public.txt"}`), "deny")
	if d.Reason != "Protected target or invalid tool call." {
		t.Fatal(d)
	}
}

func TestWindowsAmbiguousPathsDenied(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("ambiguous path reached the provider") })
	for _, tc := range []struct{ name, path string }{
		{"traversal", `..\outside.txt`},
		{"forward traversal", `../outside.txt`},
		{"rooted", `\outside.txt`},
		{"unc", `\\server\share\file.txt`},
		{"device", `\\?\C:\outside.txt`},
		{"drive relative", `C:relative.txt`},
		{"alternate stream", `notes.txt:stream`},
		{"trailing dot", `notes.`},
		{"trailing space", `notes `},
		{"reserved name", `NUL`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := invoke(t, f.home, f.input("read_file", `{"Path":`+jsonString(tc.path)+`}`), "deny")
			if d.Reason != "Protected target or invalid tool call." {
				t.Fatal(tc.name, d)
			}
		})
	}
}

func TestWindowsUnsafeACLDenied(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unsafe configuration reached the provider") })
	makeUnsafeACL(t, filepath.Join(f.home, config.Dir, "config.json"))
	d := invoke(t, f.home, f.input("update_steps", "{}"), "deny")
	if d.Reason != "Missing or unsafe host configuration." {
		t.Fatal(d)
	}
}

// Junctions are reparse points that require no symlink privilege.
func makeDirLink(t *testing.T, target, link string) {
	t.Helper()
	out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("junction unavailable: %v: %s", err, out)
	}
	t.Cleanup(func() { os.Remove(link) })
}
