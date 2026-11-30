package main

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/deploymentcrl"
)

// reportRevocation says what the revocation revoked, what it read to decide, and — separately from the renewal, which
// stops at once — when the clients of the authority stop accepting a certificate of the key already issued.
func reportRevocation(out io.Writer, dir string, plan revocationPlan) {
	name := plan.issuer.Subject.CommonName
	if len(plan.revocations) == 0 {
		fmt.Fprintf(out, "nothing more to revoke under %s: the certificate named and every other valid certificate of its key were revoked already\n", name)
	}
	serials := make([]string, 0, len(plan.sources))
	for s := range plan.sources {
		serials = append(serials, s)
	}
	sort.Strings(serials)
	verb := "revoked"
	if plan.unlisted {
		verb = "retired"
	}
	for _, s := range serials {
		fmt.Fprintf(out, "%s under %s: serial %s (%s)\n", verb, name, s, plan.sources[s])
	}
	fmt.Fprintf(out, "read %d file(s) in %s (under authority/, only issued/; not read: %s) and %d serial(s) in the issuance record\n",
		plan.scope.Files, dir, strings.Join(deploymentcrl.RevocationReadSkips, ", "), plan.recorded)
	if len(plan.scope.Links) > 0 {
		fmt.Fprintf(out, "not read, as symbolic links: %s\n", strings.Join(plan.scope.Links, ", "))
	}
	if len(plan.scope.Unfinished) > 0 {
		fmt.Fprintf(out, "not read, as temporary files an interrupted write left (no certificate is written that way): %s\n", strings.Join(plan.scope.Unfinished, ", "))
	}
	if len(plan.scope.TooLarge) > 0 {
		fmt.Fprintf(out, "not read, as larger than any certificate file: %s\n", strings.Join(plan.scope.TooLarge, ", "))
	}
	if len(plan.revocations) == 0 {
		return
	}
	fmt.Fprintln(out, "the certificate renewal does not sign this key again")
	if plan.unlisted {
		fmt.Fprintf(out, "PostgreSQL, Patroni and etcd check no revocation list: a certificate of this key already issued is accepted until it ends (%s)\n",
			plan.lastEnd.UTC().Format(time.RFC3339))
	} else {
		fmt.Fprintf(out, "the deployment's lists name these serials; a client that checks them through the certificate's distribution point refuses them from its next fetch (a list lasts %s). The deployment's own services do not check the lists: they accept a certificate of this key already issued until it ends (%s)\n",
			deploymentcrl.DefaultValidity, plan.lastEnd.UTC().Format(time.RFC3339))
	}
	// ★ The renewal container looks once when it starts, with the control plane's name and door it was made with:
	// a restart withdraws the key from any context this command runs in (on the host or from the deployment's
	// image, where the directory is the container's), with no name the host has to resolve.
	fmt.Fprintf(out, "the control plane stops handing out renewals of this key at this machine's next renewal look (once a day); to stop them now, restart this machine's renewal container, in the deployment directory (with the project name it was started with, dsse in install-order.txt):\n"+
		"  docker compose -p dsse --env-file deployment.env restart dsse-certificate-renewal\n")
}
