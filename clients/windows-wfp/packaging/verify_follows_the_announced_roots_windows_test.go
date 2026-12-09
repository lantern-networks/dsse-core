//go:build windows

package packaging

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func verifyTestRoot(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func shaHex(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

// verifyJudges runs the script's own Get-AnnouncedInterceptionRoots (taken out of the script by the PowerShell
// parser, so nothing else in the script runs) and asks whether a chain ending at chainRoot is inspected by this
// deployment, the way section 6 asks it.
func verifyJudges(t *testing.T, dataDir string, chainRoot []byte) string {
	t.Helper()
	script, err := filepath.Abs("verify-windows-install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	ps := `
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:T_SCRIPT, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Get-Sha256Hex','Get-AnnouncedInterceptionRoots' }, $true)) { Invoke-Expression $f.Extent.Text }
$a = Get-AnnouncedInterceptionRoots -DataDir $env:T_DATA -Payload $null
if (-not $a) { 'NONE'; exit }
$sha = Get-Sha256Hex ([Convert]::FromBase64String($env:T_CHAIN))
if ($a.Sha256 -contains $sha) { 'PASS' } else { 'FAIL' }
`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps)
	cmd.Env = append(os.Environ(), "T_SCRIPT="+script, "T_DATA="+dataDir, "T_CHAIN="+base64.StdEncoding.EncodeToString(chainRoot))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("powershell: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func writePointer(t *testing.T, dir string, fps ...string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"serial": 7, "interception_root_sha256": fps})
	if err := os.WriteFile(filepath.Join(dir, "trust_anchor_pointer.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// W-VERIFY (12-05, sa.lab051): after the organization switched roots, a device inspected under the new root
// FAILED, because the script compared against the root written at install.
func TestVerifyJudgesInspectionByTheRootsTheDeploymentAnnouncesNow(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("no powershell.exe")
	}
	oldRoot, newRoot := verifyTestRoot(t, "old"), verifyTestRoot(t, "new")
	installPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldRoot})

	t.Run("after the switch, inspected under the new root: PASS", func(t *testing.T) {
		d := t.TempDir()
		_ = os.WriteFile(filepath.Join(d, "interception-root.pem"), installPEM, 0o644)
		writePointer(t, d, shaHex(oldRoot), shaHex(newRoot))
		if got := verifyJudges(t, d, newRoot); got != "PASS" {
			t.Fatalf("got %s", got)
		}
	})
	t.Run("the pointer in enroll\\ is read as well", func(t *testing.T) {
		d := t.TempDir()
		_ = os.MkdirAll(filepath.Join(d, "enroll"), 0o755)
		_ = os.WriteFile(filepath.Join(d, "interception-root.pem"), installPEM, 0o644)
		writePointer(t, filepath.Join(d, "enroll"), shaHex(newRoot))
		if got := verifyJudges(t, d, newRoot); got != "PASS" {
			t.Fatalf("got %s", got)
		}
	})
	t.Run("a device that knows only the old root, inspected under the new: FAIL", func(t *testing.T) {
		d := t.TempDir()
		_ = os.WriteFile(filepath.Join(d, "interception-root.pem"), installPEM, 0o644)
		if got := verifyJudges(t, d, newRoot); got != "FAIL" {
			t.Fatalf("got %s", got)
		}
		writePointer(t, d, shaHex(oldRoot))
		if got := verifyJudges(t, d, newRoot); got != "FAIL" {
			t.Fatalf("with a pointer naming only the old root, got %s", got)
		}
	})
	t.Run("the old root after it is retired from the announced list: FAIL", func(t *testing.T) {
		d := t.TempDir()
		_ = os.WriteFile(filepath.Join(d, "interception-root.pem"), installPEM, 0o644)
		writePointer(t, d, shaHex(newRoot))
		if got := verifyJudges(t, d, oldRoot); got != "FAIL" {
			t.Fatalf("got %s", got)
		}
	})
	t.Run("before any announcement, the install root still decides", func(t *testing.T) {
		d := t.TempDir()
		_ = os.WriteFile(filepath.Join(d, "interception-root.pem"), installPEM, 0o644)
		if got := verifyJudges(t, d, oldRoot); got != "PASS" {
			t.Fatalf("got %s", got)
		}
	})
}
