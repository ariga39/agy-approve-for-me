package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Validate the original spelling before Clean can erase an ambiguous
// component. New files may have a missing suffix, never a redirected prefix.
func ValidatePath(path string) error {
	path = filepath.FromSlash(path)
	if len(path) < 3 || !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || path[1] != ':' {
		return os.ErrInvalid
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return os.ErrPermission
	}
	var fs [32]uint16
	if windows.GetVolumeInformation(root, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil || windows.UTF16ToString(fs[:]) != "NTFS" {
		return os.ErrPermission
	}
	if len(path) == 3 {
		return nil
	}
	prefix := path[:3]
	missing := false
	for _, part := range strings.Split(strings.TrimSuffix(path[3:], `\`), `\`) {
		base, _, _ := strings.Cut(part, ".")
		if part == "" || strings.ContainsAny(part, "<>:\"|?*%\x00") || strings.TrimRight(part, " .") != part || base != "" && !filepath.IsLocal(strings.TrimRight(base, " ")) {
			return os.ErrInvalid
		}
		if missing {
			continue
		}
		prefix = filepath.Join(prefix, part)
		ptr, err := windows.UTF16PtrFromString(prefix)
		if err != nil {
			return err
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if os.IsNotExist(err) {
			missing = true
			continue
		}
		if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return os.ErrPermission
		}
	}
	return nil
}

func currentSID() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

// Reject any effective foreign allow, including inherited grants. Do not
// try to prove that a deny ACE or group membership cancels an allow.
func checkACL(sd *windows.SECURITY_DESCRIPTOR, user *windows.SID, private bool) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return os.ErrPermission
	}
	if !owner.Equals(user) && !(owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && windows.GetCurrentProcessToken().IsElevated()) {
		return os.ErrPermission
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return os.ErrPermission
	}
	const deleteChild = 0x40
	var forbidden windows.ACCESS_MASK = windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | deleteChild | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES
	if private {
		forbidden |= windows.FILE_READ_DATA | windows.GENERIC_READ
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return os.ErrPermission
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return os.ErrPermission
		}
		if ace.Mask&forbidden != 0 {
			// x/sys exposes the first DWORD of the variable-length SID.
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.Equals(user) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				return os.ErrPermission
			}
		}
	}
	return nil
}

func privateAttributes(user *windows.SID) (*windows.SecurityAttributes, error) {
	id := user.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + id + "D:P(A;OICI;FA;;;" + id + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

func CheckDir(path string) error {
	return checkDir(path, false, nil)
}

func checkDir(path string, private bool, create *windows.SecurityAttributes) error {
	if err := ValidatePath(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && create != nil {
		if err := checkDir(filepath.Dir(path), true, create); err != nil {
			return err
		}
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		if err := windows.CreateDirectory(name, create); err != nil && !os.IsExist(err) {
			return err
		}
		return checkDir(path, true, nil)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return os.ErrPermission
	}
	user, err := currentSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return checkACL(sd, user, private)
}

func Open(path string, kind Kind) (*os.File, error) {
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	user, err := currentSID()
	if err != nil {
		return nil, err
	}
	access, disposition := uint32(windows.GENERIC_READ), uint32(windows.OPEN_EXISTING)
	var sa *windows.SecurityAttributes
	if kind == Audit {
		access = windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.FILE_APPEND_DATA
		disposition = windows.OPEN_ALWAYS
		sa, err = privateAttributes(user)
		if err != nil {
			return nil, err
		}
	}
	if err := checkDir(filepath.Dir(path), kind != Regular, sa); err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(filepath.FromSlash(path))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var st windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &st) != nil || st.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return nil, os.ErrPermission
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || checkACL(sd, user, kind != Regular) != nil {
		windows.CloseHandle(h)
		return nil, os.ErrPermission
	}
	return os.NewFile(uintptr(h), path), nil
}

func identity(f *os.File, info os.FileInfo) (FileEvidence, error) {
	var st windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &st); err != nil {
		return FileEvidence{}, err
	}
	return FileEvidence{Dev: uint64(st.VolumeSerialNumber), Ino: uint64(st.FileIndexHigh)<<32 | uint64(st.FileIndexLow)}, nil
}
