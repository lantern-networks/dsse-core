//go:build windows

package svcconfig

import "testing"

// The MSI registers the updater with a quoted publisher whose organisation name has spaces and a comma. It reads
// back as one value, the one the service receives.
func TestAQuotedPublisherReadsBackWhole(t *testing.T) {
	image := `"C:\Program Files\Lantern DSSE\dsse-updater.exe" --service-run --update-publisher "subject:LANTERN NETWORKS, INC."`
	exe, args, err := Decompose(image)
	if err != nil {
		t.Fatal(err)
	}
	if exe != `C:\Program Files\Lantern DSSE\dsse-updater.exe` {
		t.Fatalf("exe = %q", exe)
	}
	v, ok, err := FlagValue(args, "update-publisher")
	if err != nil || !ok || v != "subject:LANTERN NETWORKS, INC." {
		t.Fatalf("publisher = %q %t %v", v, ok, err)
	}
	if _, again, err := Decompose(Compose(exe, args)); err != nil || len(again) != len(args) || again[2] != args[2] {
		t.Fatalf("the line does not survive a round trip: %q %v", again, err)
	}
}

func TestFlagValueForms(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		want    string
		present bool
		bad     bool
	}{
		{args: []string{"--service-run"}},
		{args: []string{"--update-publisher", "subject:A B"}, want: "subject:A B", present: true},
		{args: []string{"-update-publisher=subject:A"}, want: "subject:A", present: true},
		{args: []string{"--update-publisher", ""}, want: "", present: true},
		{args: []string{"--update-publisher"}, bad: true},
		{args: []string{"--update-publisher", "a", "--update-publisher=b"}, bad: true},
		{args: []string{"--update-publisher-extra", "x"}},
	} {
		v, ok, err := FlagValue(tc.args, "update-publisher")
		if (err != nil) != tc.bad || v != tc.want || ok != tc.present {
			t.Fatalf("%v: got %q %t %v", tc.args, v, ok, err)
		}
	}
}
