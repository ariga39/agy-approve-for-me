package reviewer

import (
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const nonblock = 0

func ordinary(info os.FileInfo) bool {
	return info.Sys().(*syscall.Win32FileAttributeData).FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

// Some ancestors (including Windows Temp) permit traversal but not
// directory listing. Pin the parent without following any reparse point,
// then verify that os.Root opened that exact directory.
func pinDirectory(parent string) (*os.Root, error) {
	drive, err := windows.UTF16PtrFromString(parent[:3])
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return nil, os.ErrPermission
	}
	name, err := windows.NewNTUnicodeString(`\??\` + parent)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: name, Attributes: windows.OBJ_DONT_REPARSE | windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, windows.FILE_READ_ATTRIBUTES, &oa, &status, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, 0, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(h), parent)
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
