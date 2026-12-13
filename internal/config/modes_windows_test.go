package config

import (
	"testing"

	"golang.org/x/sys/windows"
)

func testModes(t *testing.T, home, dir, path string, must func(error), reject func()) {
	for _, name := range []string{dir, path} {
		orig, err := windows.GetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		must(err)
		acl, _, err := orig.DACL()
		must(err)
		bad, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;WD)")
		must(err)
		public, _, err := bad.DACL()
		must(err)
		set := func(a *windows.ACL) {
			must(windows.SetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, a, nil))
		}
		set(public)
		reject()
		if _, err := LoadAPI(home); err == nil {
			t.Fatal("projection accepted broad ACL")
		}
		set(acl)
	}
}
