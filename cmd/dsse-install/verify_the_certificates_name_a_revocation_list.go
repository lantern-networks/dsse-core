package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// deploymentCRLNotPublishedEnv is written to deployment.env where the plan said the deployment publishes no
// revocation lists (Plan.DeploymentCRLNotPublished).
const deploymentCRLNotPublishedEnv = "DSSE_DEPLOYMENT_CRL_NOT_PUBLISHED"

// verifyTheCertificatesNameARevocationList says whether the deployment's own certificates name where a client asks
// whether they were revoked.
//
// ★★★ AN UNANSWERED QUESTION IS NOT A PASS (2026-11-26). Deployments made from plans that declared no origins
// issued certificates naming nowhere to ask. Nothing in this walk said so, and the Windows installation check
// reported it as "not checked" — while every Windows client that requires an online revocation answer (curl.exe
// and Git for Windows with Schannel, .NET with revocation checking) refused those certificates. A deployment whose
// plan said, in so many words, that it publishes none is told so; any other deployment without them fails here.
func verifyTheCertificatesNameARevocationList(dir string, env map[string]string) []verifyResult {
	const name = "the deployment's certificates name a revocation list"
	var missing, named []string
	for _, file := range []string{"management.crt", "transport.crt"} {
		cert, err := readCertificate(filepath.Join(dir, file))
		if err != nil {
			return []verifyResult{{name: name, ok: false, note: fmt.Sprintf("%s could not be read: %v", file, err)}}
		}
		if len(cert.CRLDistributionPoints) == 0 {
			missing = append(missing, file)
			continue
		}
		named = append(named, cert.CRLDistributionPoints...)
	}
	declaredNone := strings.TrimSpace(env[deploymentCRLNotPublishedEnv]) == "1"
	switch {
	case len(missing) == 0:
		return []verifyResult{{name: name, ok: true, note: strings.Join(uniqueStrings(named), ", ")}}
	case declaredNone && len(named) == 0:
		return []verifyResult{{name: name, ok: true, note: "the plan says this deployment publishes no revocation lists " +
			"(deployment_crl_not_published): a client that requires an online revocation answer refuses its certificates"}}
	default:
		return []verifyResult{{name: name, ok: false, note: fmt.Sprintf("%s name nowhere to ask whether they were revoked, "+
			"and the plan did not say this deployment publishes none. curl.exe and Git for Windows with Schannel, and .NET "+
			"with revocation checking, refuse such a certificate. The addresses are written when a certificate is issued and "+
			"cannot be added: a deployment is made again with deployment_crl_origins in its plan (docs/deployment.md, "+
			"\"Publishing revocation lists\")", strings.Join(missing, " and "))}}
	}
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
