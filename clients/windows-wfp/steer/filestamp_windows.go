//go:build windows

package main

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

// fileStamp identifies one version of one file: the volume, the file number, and the NTFS update sequence number
// (USN) of the file's last change. The volume and file number alone are not enough: overwriting a file in place
// keeps its number, so two different contents would look like one file. Its modification time and size are not
// enough either, because whoever can write the file can set both. The USN is assigned by the file system on
// every change and cannot be set back by the writer.
//
// absent marks "no file at this path", a state that can be compared like any other (nothing can be launched
// from a path with no file).
type fileStamp struct {
	volume uint32
	id     [16]byte
	usn    int64
	absent bool
}

const fsctlReadFileUsnData = 0x000900eb

var procDeviceIoControl = kernel32.NewProc("DeviceIoControl")

// fileStampOf reads the stamp of the file at path. ok=false means it could not be read (no change journal on the
// volume, no access, any other error): callers treat that as "a different file", the side that verifies again.
// A variable so the tests can stand in for the file system.
var fileStampOf = func(path string) (fileStamp, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fileStamp{}, false
	}
	const fileReadAttributes = 0x80
	h, err := syscall.CreateFile(p, fileReadAttributes, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if err == syscall.ERROR_FILE_NOT_FOUND || err == syscall.ERROR_PATH_NOT_FOUND {
			return fileStamp{absent: true}, true
		}
		return fileStamp{}, false
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return fileStamp{}, false
	}
	usn, ok := readFileUSN(h)
	if !ok {
		return fileStamp{}, false
	}
	st := fileStamp{volume: info.VolumeSerialNumber, usn: usn}
	binary.LittleEndian.PutUint32(st.id[0:4], info.FileIndexLow)
	binary.LittleEndian.PutUint32(st.id[4:8], info.FileIndexHigh)
	return st, true
}

// readFileUSN returns the USN of the file's last change (FSCTL_READ_FILE_USN_DATA). A zero USN means the volume
// keeps no change journal, which says nothing about the file, so it counts as unreadable.
func readFileUSN(h syscall.Handle) (int64, bool) {
	buf := make([]byte, 1024)
	var got uint32
	r, _, _ := procDeviceIoControl.Call(uintptr(h), fsctlReadFileUsnData, 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&got)), 0)
	if r == 0 || got < 8 {
		return 0, false
	}
	var off int
	switch binary.LittleEndian.Uint16(buf[4:6]) { // USN_RECORD MajorVersion
	case 2:
		off = 24 // RecordLength, versions, 64-bit file and parent numbers, then Usn
	case 3:
		off = 40 // 128-bit file and parent numbers
	default:
		return 0, false
	}
	if int(got) < off+8 {
		return 0, false
	}
	usn := int64(binary.LittleEndian.Uint64(buf[off : off+8]))
	return usn, usn != 0
}
