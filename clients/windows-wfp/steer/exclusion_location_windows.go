//go:build windows

package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WHERE A SIGNATURE EXCLUSION MAY STAND (R4-1, 12-19).
//
// The driver bypasses a signature-verified app by its path alone. Verifying the signature says what the file was
// when it was checked; it says nothing about who can put a different file at that path afterwards, or a DLL beside
// it that the excluded process loads. A path an ordinary user can change is therefore never put in the table,
// however well signed the file there is: its connections go to DSSE Edge like any other's. Only a path that
// nobody but the machine's administrators, SYSTEM and TrustedInstaller can change is.
//
// Checked for the NT path the table would hold, its folder and every folder above it up to the volume root:
//   - the file: write, append, delete, change permissions, take ownership;
//   - its folder: create files or folders, delete children, delete, change permissions, take ownership (creating a
//     file is enough to plant a DLL the excluded process loads);
//   - every folder above: delete, delete children, change permissions, take ownership. Creating is not counted:
//     it cannot replace a path that exists (C:\ lets Authenticated Users create folders by default).
//
// Any of those granted to anyone but BUILTIN\Administrators (S-1-5-32-544), SYSTEM (S-1-5-18) or
// NT SERVICE\TrustedInstaller makes the path changeable. A person's own account counts as "anyone", even an
// administrator's: their unelevated processes hold the same rights. The owner is held to the same test (an owner
// can always change permissions). Only the entries that apply to the object itself count (an inherit-only entry,
// such as CREATOR OWNER on C:\Program Files, does not apply to the folder it is on). Deny entries are not read: a
// grant is counted even if a deny might cancel it, the side that steers more, never less.
//
// "Cannot be confirmed" counts the same as changeable: permissions that cannot be read, a volume that is not a
// fixed local NTFS disk (removable, USB, SD, a virtual disk file attached by a user, a network path), or a
// junction or symbolic link anywhere in the path.

// exclusionLocation is the answer for one path.
type exclusionLocation struct {
	ok     bool
	where  string // "the file", "its folder", "a folder above it", "cannot be confirmed"
	detail string
}

func (l exclusionLocation) String() string {
	if l.ok {
		return "only administrators, SYSTEM and TrustedInstaller can change it"
	}
	return l.where + ": " + l.detail
}

// exclusionLocationOf judges an NT path. A variable so the tests can place files anywhere.
var exclusionLocationOf = realExclusionLocation

const (
	fileWriteData     = 0x0002 // also FILE_ADD_FILE on a folder
	fileAppendData    = 0x0004 // also FILE_ADD_SUBDIRECTORY on a folder
	fileDeleteChild   = 0x0040
	accessDelete      = 0x00010000
	accessWriteDAC    = 0x00040000
	accessWriteOwner  = 0x00080000
	genericAll        = 0x10000000
	genericWrite      = 0x40000000
	fileAllAccess     = 0x001F01FF
	fileGenericWrite  = 0x00120116
	aceInheritOnly    = 0x08
	aceTypeAllowed    = 0x0
	aceTypeAllowedCB  = 0x9
	aceTypeAllowedObj = 0x5
	aceTypeAllowedCBO = 0xB

	rightsOnFile        = fileWriteData | fileAppendData | accessDelete | accessWriteDAC | accessWriteOwner
	rightsOnItsFolder   = fileWriteData | fileAppendData | fileDeleteChild | accessDelete | accessWriteDAC | accessWriteOwner
	rightsOnFolderAbove = fileDeleteChild | accessDelete | accessWriteDAC | accessWriteOwner
)

// trustedSIDs may change anything: BUILTIN\Administrators, SYSTEM, NT SERVICE\TrustedInstaller.
var trustedSIDs = map[string]bool{
	"S-1-5-32-544": true,
	"S-1-5-18":     true,
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
}

var ntVolumePath = regexp.MustCompile(`(?i)^\\Device\\HarddiskVolume[0-9]+\\`)

func realExclusionLocation(nt string) exclusionLocation {
	unconfirmed := func(format string, a ...any) exclusionLocation {
		return exclusionLocation{where: "cannot be confirmed", detail: fmt.Sprintf(format, a...)}
	}
	m := ntVolumePath.FindString(nt)
	if m == "" {
		return unconfirmed("%s is not on a local disk volume", nt)
	}
	volume := `\\?\GLOBALROOT` + strings.TrimSuffix(m, `\`)
	if why := volumeNotFixedNTFS(volume); why != "" {
		return unconfirmed("%s", why)
	}
	parts := strings.Split(strings.Trim(nt[len(m):], `\`), `\`)
	if len(parts) == 0 || parts[0] == "" {
		return unconfirmed("%s names no file", nt)
	}
	// The volume root, every folder down to the file's, and the file.
	paths := []string{volume + `\`}
	for i := range parts {
		paths = append(paths, volume+`\`+strings.Join(parts[:i+1], `\`))
	}
	for i, p := range paths {
		rights, where := uint32(rightsOnFolderAbove), "a folder above it"
		switch i {
		case len(paths) - 1:
			rights, where = rightsOnFile, "the file"
		case len(paths) - 2:
			rights, where = rightsOnItsFolder, "its folder"
		}
		shown := strings.TrimPrefix(p, `\\?\GLOBALROOT`)
		sd, reparse, err := securityOf(p)
		if i == len(paths)-1 && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			break // nothing at the path (a running app renamed itself away): its folder decides who could put one
		}
		if err != nil {
			return unconfirmed("the permissions of %s could not be read (%v)", shown, err)
		}
		if reparse {
			return unconfirmed("%s is a junction or symbolic link", shown)
		}
		who, err := changeableBy(sd, rights)
		if err != nil {
			return unconfirmed("the permissions of %s could not be read (%v)", shown, err)
		}
		if who != "" {
			return exclusionLocation{where: where, detail: fmt.Sprintf("%s can be changed by %s", shown, who)}
		}
	}
	return exclusionLocation{ok: true}
}

// securityOf reads the owner and DACL of a file or folder without following a reparse point, and says whether it
// is one.
func securityOf(path string) (*windows.SECURITY_DESCRIPTOR, bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, false, err
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, false, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, true, nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, false, err
	}
	return sd, false, nil
}

// changeableBy names someone other than the trusted three who holds any of rights on the object sd describes
// (its owner, or an allow entry that applies to the object itself), or "" if nobody does. An entry it cannot read
// is an error, never a pass.
func changeableBy(sd *windows.SECURITY_DESCRIPTOR, rights uint32) (string, error) {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "", errors.New("no owner")
	}
	if !trustedSIDs[owner.String()] {
		return "its owner " + principalName(owner), nil
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		// No DACL at all, or a NULL DACL: everyone has every right.
		return "everyone (it has no access control list)", nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "", fmt.Errorf("entry %d: %w", i, err)
		}
		if ace.Header.AceFlags&aceInheritOnly != 0 {
			continue // applies only to what is created inside, not to this object
		}
		switch ace.Header.AceType {
		case aceTypeAllowed, aceTypeAllowedCB:
		case aceTypeAllowedObj, aceTypeAllowedCBO:
			return "", fmt.Errorf("entry %d is an object entry", i)
		default:
			continue // deny, audit, label: not grants
		}
		mask := uint32(ace.Mask)
		if mask&genericAll != 0 {
			mask |= fileAllAccess
		}
		if mask&genericWrite != 0 {
			mask |= fileGenericWrite
		}
		if mask&rights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !trustedSIDs[sid.String()] {
			return principalName(sid), nil
		}
	}
	return "", nil
}

func principalName(sid *windows.SID) string {
	if acct, dom, _, err := sid.LookupAccount(""); err == nil && acct != "" {
		if dom != "" {
			return dom + `\` + acct + " (" + sid.String() + ")"
		}
		return acct + " (" + sid.String() + ")"
	}
	return sid.String()
}

const (
	ioctlStorageQueryProperty = 0x002D1400
	busType1394               = 0x4
	busTypeUSB                = 0x7
	busTypeSD                 = 0xC
	busTypeMMC                = 0xD
	busTypeFileBackedVirtual  = 0xF
)

// volumeNotFixedNTFS says why a volume is not a fixed local NTFS disk, or "" when it is.
func volumeNotFixedNTFS(volume string) string {
	p, err := windows.UTF16PtrFromString(volume)
	if err != nil {
		return err.Error()
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fmt.Sprintf("the volume %s could not be opened (%v)", volume, err)
	}
	defer windows.CloseHandle(h)
	query := [12]byte{} // STORAGE_PROPERTY_QUERY: StorageDeviceProperty, PropertyStandardQuery
	var desc [1024]byte
	var n uint32
	if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty, &query[0], uint32(len(query)), &desc[0], uint32(len(desc)), &n, nil); err != nil || n < 32 {
		return fmt.Sprintf("the disk under %s could not be identified (%v)", volume, err)
	}
	removable := desc[10] != 0
	bus := *(*uint32)(unsafe.Pointer(&desc[28]))
	switch {
	case removable:
		return "it is on removable media"
	case bus == busTypeUSB || bus == busType1394 || bus == busTypeSD || bus == busTypeMMC:
		return fmt.Sprintf("it is on an external disk (bus type %d)", bus)
	case bus == busTypeFileBackedVirtual:
		return "it is on a virtual disk file attached to this machine"
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil {
		return err.Error()
	}
	rh, err := windows.CreateFile(root, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fmt.Sprintf("the root of %s could not be opened (%v)", volume, err)
	}
	defer windows.CloseHandle(rh)
	fs := make([]uint16, 64)
	if err := windows.GetVolumeInformationByHandle(rh, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil {
		return fmt.Sprintf("the file system of %s could not be read (%v)", volume, err)
	}
	if name := windows.UTF16ToString(fs); !strings.EqualFold(name, "NTFS") {
		return fmt.Sprintf("its file system is %s, not NTFS", name)
	}
	return ""
}
