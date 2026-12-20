//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

// The permission reading of the place check, on security descriptors written out (SDDL).
func TestThePlaceCheckReadsThePermissions(t *testing.T) {
	const ti = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	const person = "S-1-5-21-1-2-3-1001"
	cases := []struct {
		name   string
		sddl   string
		rights uint32
		want   bool // changeable
	}{
		{"Program Files as Windows ships it", "O:" + ti + "D:P(A;;FA;;;" + ti + ")(A;CIIO;GA;;;" + ti + ")(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)",
			rightsOnItsFolder, false},
		{"the drive root: Authenticated Users may only create folders", "O:" + ti + "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;;0x4;;;AU)(A;OICIIO;SDGXGWGR;;;AU)",
			rightsOnFolderAbove, false},
		{"the drive root, as a file's own folder", "O:" + ti + "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;;0x4;;;AU)(A;OICIIO;SDGXGWGR;;;AU)",
			rightsOnItsFolder, true},
		{"Users hold GENERIC_WRITE on the file", "O:BAD:(A;;FA;;;BA)(A;;GW;;;BU)", rightsOnFile, true},
		{"Users hold GENERIC_WRITE on a folder above (no delete in it)", "O:BAD:(A;;FA;;;BA)(A;;GW;;;BU)", rightsOnFolderAbove, false},
		{"Users hold GENERIC_ALL on a folder above", "O:BAD:(A;;FA;;;BA)(A;;GA;;;BU)", rightsOnFolderAbove, true},
		{"a person's account holds WRITE_DAC", "O:BAD:(A;;FA;;;BA)(A;;WD;;;" + person + ")", rightsOnFile, true},
		{"a person owns it", "O:" + person + "D:(A;;FA;;;BA)", rightsOnFile, true},
		{"no access control list at all (NULL DACL)", "O:BAD:NO_ACCESS_CONTROL", rightsOnFile, true},
		{"a deny does not cancel a grant here", "O:BAD:(D;;FA;;;BU)(A;;FA;;;BA)(A;;0x2;;;BU)", rightsOnFile, true},
		{"read and execute only", "O:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;WD)", rightsOnFile, false},
	}
	for _, c := range cases {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		who, err := changeableBy(sd, c.rights)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (who != "") != c.want {
			t.Errorf("%s: changeable by %q, want changeable=%v", c.name, who, c.want)
		}
	}
}
