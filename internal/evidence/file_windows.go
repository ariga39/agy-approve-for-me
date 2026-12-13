package evidence

import (
	"os"
	"path/filepath"
	"unsafe"

	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
	"golang.org/x/sys/windows"
)

func trustedPrincipal(sid, user *windows.SID) bool {
	return sid != nil && sid.IsValid() && (sid.Equals(user) ||
		sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

func trustedDescriptor(sd *windows.SECURITY_DESCRIPTOR, private bool) bool {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || !trustedPrincipal(owner, token.User.Sid) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false
	}
	// Traverse and synchronize are common AppContainer capability grants.
	allowed := windows.ACCESS_MASK(windows.FILE_EXECUTE | windows.SYNCHRONIZE)
	if !private {
		allowed |= windows.FILE_GENERIC_READ | windows.GENERIC_READ | windows.GENERIC_EXECUTE
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		// GetAce exposes the inline SID as its first DWORD (SidStart).
		if ace.Mask&^allowed != 0 && !trustedPrincipal((*windows.SID)(unsafe.Pointer(&ace.SidStart)), token.User.Sid) {
			return false
		}
	}
	return true
}

// Protect new files and directories at creation, before any data is written.
func privateAttributes() (*windows.SecurityAttributes, error) {
	return attributes("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;")
}

func PipeAttributes() (*windows.SecurityAttributes, error) {
	return attributes("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;")
}

func TrustedPipe(h windows.Handle) bool {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	return err == nil && trustedDescriptor(sd, true)
}

func attributes(prefix string) (*windows.SecurityAttributes, error) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(prefix + token.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// OPEN_REPARSE_POINT protects the leaf only. Check every parent before
// opening the leaf, without imposing a private DACL on OS ancestors.
func hostPath(path string) (*uint16, error) {
	if !pathutil.Absolute(path) {
		return nil, os.ErrInvalid
	}
	path = filepath.Clean(path)
	root := path[:3]
	drive, err := windows.UTF16PtrFromString(root)
	if err != nil || windows.GetDriveType(drive) == windows.DRIVE_REMOTE {
		return nil, os.ErrPermission
	}
	for i := 3; i < len(path); i++ {
		if path[i] != filepath.Separator {
			continue
		}
		parent, err := windows.UTF16PtrFromString(`\\?\` + path[:i])
		if err != nil {
			return nil, err
		}
		attr, err := windows.GetFileAttributes(parent)
		if err != nil {
			return nil, err
		}
		if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return nil, os.ErrPermission
		}
	}
	return windows.UTF16PtrFromString(`\\?\` + path)
}

func MkdirPrivate(path string) error {
	name, err := hostPath(path)
	if err != nil {
		return err
	}
	sa, err := privateAttributes()
	if err != nil {
		return err
	}
	return windows.CreateDirectory(name, sa)
}

func open(path string, kind Kind) (*os.File, error) {
	name, err := hostPath(path)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL)
	disposition := uint32(windows.OPEN_EXISTING)
	var sa *windows.SecurityAttributes
	if kind == Audit {
		sa, err = privateAttributes()
		if err != nil {
			return nil, err
		}
		access |= windows.FILE_APPEND_DATA
		disposition = windows.OPEN_ALWAYS
	} else if kind < Directory {
		access |= windows.GENERIC_READ
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS
	h, err := windows.CreateFile(name, access, share, sa, disposition, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func inspect(f *os.File, kind Kind) (os.FileInfo, FileEvidence, error) {
	h := windows.Handle(f.Fd())
	var id windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &id) != nil || id.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, FileEvidence{}, os.ErrPermission
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || !trustedDescriptor(sd, kind == Config || kind == ConfigDir || kind == Audit) {
		return nil, FileEvidence{}, os.ErrPermission
	}
	info, err := f.Stat()
	if err != nil || kind >= Directory && !info.IsDir() || kind < Directory && !info.Mode().IsRegular() {
		return nil, FileEvidence{}, os.ErrPermission
	}
	return info, FileEvidence{
		Path: f.Name(), Dev: uint64(id.VolumeSerialNumber), Ino: uint64(id.FileIndexHigh)<<32 | uint64(id.FileIndexLow),
		Size: info.Size(), Mode: info.Mode(), Security: sd.String(),
	}, nil
}

// Preserve the supplied path so a junction cannot disappear before validation.
func BrainPath(path string) (string, error) {
	return filepath.Clean(path), nil
}
