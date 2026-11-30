package deploymentcrl

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// RevocationReadSkips are the directories at the top of a deployment directory that hold no certificate the
// deployment's authorities issued: what is written after the deployment runs (runtime/) and each organization's
// inspection roots (interception-roots/). Under authority/, only issued/ — the record of what was issued for the other
// machines — holds such certificates; the rest is private keys and records.
var RevocationReadSkips = []string{"runtime", "interception-roots"}

// HeldCertificate is a certificate found in a deployment directory, and the file it is in.
type HeldCertificate struct {
	Path        string
	Certificate *x509.Certificate
}

// ReadScope is what ReadDeploymentCertificates read: how many files, and which it did not read and why.
type ReadScope struct {
	Files    int
	TooLarge []string
	Links    []string
	// Unfinished are temporary files a durable write left when it was cut short (".<name>.tmp…"); only the
	// deployment's records are written that way, never a certificate.
	Unfinished []string
}

// readFileLimit is a file larger than any certificate file the deployment writes; such a file is said, not read.
const readFileLimit = 1 << 20

// ReadDeploymentCertificates reads every certificate the deployment directory holds where the deployment keeps them:
// the whole directory except authority/ (but its issued/) and RevocationReadSkips — the deployment's own files, what a
// renewal or an upgrade replaced, and what was issued for the other machines.
//
// ★ A PLACE THAT CANNOT BE READ IS AN ERROR, NOT AN EMPTY PLACE (0.5.0 candidate re-review). The revocation read
// these places and skipped whatever it could not read: a copy it could not open was a valid serial it did not revoke,
// and it reported the revocation done. Every directory and file it cannot read stops it, naming the path; what it
// did not read for another reason — a symbolic link, a file larger than any certificate file — is answered in the
// scope, for the revocation to say.
func ReadDeploymentCertificates(dir string) ([]HeldCertificate, ReadScope, error) {
	var out []HeldCertificate
	var scope ReadScope
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, scope, err
	}
	skip := map[string]bool{}
	for _, s := range RevocationReadSkips {
		skip[s] = true
	}
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if len(parts) == 1 && skip[parts[0]] {
				return filepath.SkipDir
			}
			if parts[0] == "authority" && len(parts) == 2 && parts[1] != "issued" {
				return filepath.SkipDir
			}
			return nil
		}
		if parts[0] == "authority" && (len(parts) < 3 || parts[1] != "issued") {
			return nil // authority/ itself: private keys and records, no certificate the revocation looks for
		}
		if d.Type()&fs.ModeSymlink != 0 {
			scope.Links = append(scope.Links, rel)
			return nil
		}
		if name := d.Name(); strings.HasPrefix(name, ".") && strings.Contains(name, ".tmp") {
			scope.Unfinished = append(scope.Unfinished, rel)
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if info.Size() > readFileLimit {
			scope.TooLarge = append(scope.TooLarge, rel)
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		scope.Files++
		for rest := raw; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue // not a certificate this deployment issued
			}
			out = append(out, HeldCertificate{Path: rel, Certificate: c})
		}
		return nil
	})
	if walkErr != nil {
		var pathErr *fs.PathError
		if errors.As(walkErr, &pathErr) && errors.Is(walkErr, fs.ErrPermission) {
			return nil, scope, fmt.Errorf("%w — run the revocation as the account that owns the deployment directory, or as root", walkErr)
		}
		return nil, scope, walkErr
	}
	return out, scope, nil
}
