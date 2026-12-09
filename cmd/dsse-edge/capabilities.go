package main

import "flag"

// capabilities.go — what this binary does that an installer must know before it starts it.
//
// `dsse-edge -capabilities` prints one name per line and exits, touching nothing. An installer asks it of the
// image a deployment names before it starts that image on state the image might not understand.
//
//   - closes-a-restored-database: a control plane started on a database restored from a backup closes what the
//     restore brought back (sessions, tokens, one-time values, grants) before it serves (after_a_restore.go). A
//     control plane without it serves them. `dsse-install -backup` and `-restore` refuse an image without it.
var binaryCapabilities = []string{
	capabilityClosesARestoredDatabase,
}

const capabilityClosesARestoredDatabase = "closes-a-restored-database"

// registerCapabilitiesFlag defines -capabilities. Here rather than in main.go, which takes no new flags.
func registerCapabilitiesFlag() *bool {
	return flag.Bool("capabilities", false, "print what this binary does that an installer must know before it starts it, one per line, and exit (see capabilities.go)")
}
