// process_creation_decision.go — portable (no OS build tag) so the wording tests on any host.
package main

import (
	"fmt"
	"strings"
	"time"
)

// processCreationDecisionLine is what the resolver prints when it has decided, at process creation, that an
// image matches a signature-form exclusion. took runs from the moment this side received the event, which is
// already after the driver started holding the launch, so a decision that took longer than holdMs certainly
// came after the release: the line then says that this launch's first connection may have gone through the
// Edge, and why (12-14 lab, 0.5.2: before, "decided … before its first flow" was printed even when the
// flow had already been steered, and the two log lines contradicted each other).
func processCreationDecisionLine(image string, took time.Duration, holdMs int) string {
	hold := time.Duration(holdMs) * time.Millisecond
	if took < hold {
		return fmt.Sprintf("steer_capture: decided %s at process creation, before its first flow (%d ms)",
			image, took.Milliseconds())
	}
	return fmt.Sprintf("steer_capture: decided %s at process creation, but the check took %d ms and the driver "+
		"holds a launch for at most %d ms, so this launch's first connection may have gone through the Edge; "+
		"its later launches are excluded from their first connection", image, took.Milliseconds(), holdMs)
}

// reportedSelfExclusion is the agent's own image as the device report names it: the capture always lets it
// out directly (selfImage, so the agent's own dials to the Edge cannot loop), and the Console counts it as a
// built-in exclusion. Empty when the image could not be read.
func reportedSelfExclusion(selfImage string) []string {
	if s := strings.ToLower(strings.TrimSpace(selfImage)); s != "" {
		return []string{s}
	}
	return nil
}
