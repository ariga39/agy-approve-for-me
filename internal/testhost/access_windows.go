package testhost

import "golang.org/x/sys/windows"

// Share grants Users read or write access to a synthetic test file.
func Share(path string, writable bool) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	rights := "FR"
	if writable {
		rights = "FW"
	}
	// Replacing a directory's DACL also updates inherited entries on its
	// children. Keep the test user's access there, but share only the target.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;;" + rights + ";;;BU)")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
