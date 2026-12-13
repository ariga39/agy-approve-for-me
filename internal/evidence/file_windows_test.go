package evidence

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestEffectiveDACL(t *testing.T) {
	user, err := currentSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		owner, dacl string
		private, ok bool
	}{
		{"WD", "D:(A;;FA;;;SY)", false, false},
		{"SY", "D:(A;;FA;;;SY)", false, false},
		{"BA", "D:(A;;FA;;;BA)", false, windows.GetCurrentProcessToken().IsElevated()},
		{"", "", false, false},
		{"", "D:NO_ACCESS_CONTROL", false, false},
		{"", "D:(A;;FA;;;WD)", false, false},
		{"", "D:(A;ID;GW;;;BU)", false, false},
		{"", "D:(A;ID;0x40;;;AU)", false, false}, // FILE_DELETE_CHILD
		{"", "D:(A;;SD;;;BU)", false, false},
		{"", "D:(A;;WD;;;BU)", false, false},
		{"", "D:(A;;WO;;;BU)", false, false},
		{"", "D:(A;;FR;;;BU)", true, false},
		{"", "D:(A;;FR;;;BU)", false, true},
		{"", "D:(A;OIIO;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)", true, true},
	} {
		owner := tc.owner
		if owner == "" {
			owner = user.String()
		}
		sd, err := windows.SecurityDescriptorFromString("O:" + owner + tc.dacl)
		if err != nil {
			t.Fatal(tc, err)
		}
		if (checkACL(sd, user, tc.private) == nil) != tc.ok {
			t.Error(tc)
		}
	}
}

func TestAuditSecureCreation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "log", "audit")
	for range 2 {
		f, err := Open(path, Audit)
		if err != nil {
			t.Fatal(err)
		}
		for name := path; name != dir; name = filepath.Dir(name) {
			sd, err := windows.GetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			control, _, err := sd.Control()
			if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
				t.Fatal("inheritable DACL", name, err)
			}
			user, err := currentSID()
			if err != nil || checkACL(sd, user, true) != nil {
				t.Fatal("untrusted audit", name)
			}
		}
		if _, err := f.WriteString("row\n"); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "row\nrow\n" {
		t.Fatal(err, string(data))
	}
}

func TestUnsafeParentAndHandle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proof")
	if err := os.WriteFile(path, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(path, Regular)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if os.Rename(path, path+".old") == nil {
		t.Fatal("replaced pinned file")
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;OW)(A;OICI;0x40;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Recheck(f, Regular, info); err == nil {
		t.Fatal("ignored parent delete rights")
	}
	if _, err := Open(filepath.Join(dir, "new", "audit"), Audit); err == nil {
		t.Fatal("created under insecure parent")
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); !os.IsNotExist(err) {
		t.Fatal("created audit directory", err)
	}
}

func TestWindowsNames(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{`C:file`, `\file`, `\\server\share\file`, `\\?\C:\file`, `\\.\pipe\x`, `\??\C:\file`, dir + `\nul`, dir + `\CON.txt`, dir + `\a:stream`, dir + `\x. `, dir + `\x.`, dir + `\x\..\a`} {
		if ValidatePath(bad) == nil {
			t.Error("accepted", bad)
		}
	}
	path := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePath(filepath.ToSlash(strings.ToUpper(path))); err != nil {
		t.Fatal(err)
	}
	t.Run("parent junction", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "junction")
		if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		if ValidatePath(filepath.Join(link, "child")) == nil {
			t.Fatal("followed junction")
		}
		if _, err := Open(filepath.Join(link, "audit"), Audit); err == nil {
			t.Fatal("wrote through junction")
		}
	})
}
