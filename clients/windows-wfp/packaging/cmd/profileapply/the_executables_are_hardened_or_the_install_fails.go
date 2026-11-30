package main

import (
	"fmt"
	"io"
)

// hardenBinariesStep is the last step of an install: every agent executable is made runnable by administrators
// and SYSTEM only, and the answer is the step's exit code.
//
// It was reported and ignored — the failure printed, the exit zero, the package's action told not to look. An
// install in which one executable stayed runnable by a standard user then ended like any other, and the person
// installing saw success. What the product promises about its executables either holds when the installer
// says it finished, or the installer does not say so: a failure here is the install's failure, and Windows
// Installer puts the machine back as it was.
func hardenBinariesStep(directory func() (string, error), harden func(string) ([]string, error), out, errOut io.Writer) int {
	dir, err := directory()
	if err != nil {
		fmt.Fprintf(errOut, "profileapply: ★ harden binaries: %v\n", err)
		return 1
	}
	lines, err := harden(dir)
	for _, l := range lines {
		fmt.Fprintln(out, "profileapply:   "+l)
	}
	if err != nil {
		fmt.Fprintf(errOut, "profileapply: ★ harden binaries: %v\n", err)
		return 1
	}
	fmt.Fprintln(out, "profileapply: the agent binaries are executable by administrators and SYSTEM only")
	return 0
}
