package reviewer

import (
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const nonblock = 0

func ordinary(info os.FileInfo) bool {
	return info.Sys().(*syscall.Win32FileAttributeData).FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

// Go's case folding alone cannot establish that two names denote one directory.
func sameDirectory(a, b string) bool {
	if a == b {
		return true
	}
	left, err := walkDirectory(a)
	if err != nil {
		return false
	}
	defer left.Close()
	right, err := walkDirectory(b)
	if err != nil {
		return false
	}
	defer right.Close()
	x, err := left.Stat()
	if err != nil {
		return false
	}
	y, err := right.Stat()
	return err == nil && os.SameFile(x, y)
}

// Some ancestors permit traversal but not directory listing.
func walkDirectory(parent string) (*os.File, error) {
	drive, err := windows.UTF16PtrFromString(parent[:3])
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return nil, os.ErrPermission
	}
	// Check each pinned directory before resolving the next component.
	// Both NtCreateFile and os.Root use case-insensitive lookups, which
	// cannot establish containment in a case-sensitive directory.
	dir, err := openDirectory(0, `\??\`+parent[:3])
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(parent[3:], `\`) {
		if part == "" {
			continue
		}
		next, err := openDirectory(windows.Handle(dir.Fd()), part)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

// Repeat the walk on every read, including snapshot freshness checks.
func pinDirectory(parent string) (*os.Root, error) {
	dir, err := walkDirectory(parent)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	before, err := dir.Stat()
	if err != nil || !ordinary(before) {
		return nil, os.ErrPermission
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(before, actual) {
		root.Close()
		return nil, os.ErrPermission
	}
	return root, nil
}

func localFile(*os.File) bool { return true }

func singleLink(file *os.File, _ os.FileInfo) bool {
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info) == nil && info.NumberOfLinks == 1
}

func openDirectory(parent windows.Handle, part string) (*os.File, error) {
	name, err := windows.NewNTUnicodeString(part)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: name, Attributes: windows.OBJ_DONT_REPARSE | windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, windows.FILE_READ_ATTRIBUTES, &oa, &status, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, 0, 0)
	if err != nil {
		return nil, err
	}

	var flags uint32
	err = windows.GetFileInformationByHandleEx(h, windows.FileCaseSensitiveInfo, (*byte)(unsafe.Pointer(&flags)), uint32(unsafe.Sizeof(flags)))
	if err != nil || flags&windows.FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0 {
		windows.CloseHandle(h)
		return nil, os.ErrPermission
	}
	return os.NewFile(uintptr(h), part), nil
}
