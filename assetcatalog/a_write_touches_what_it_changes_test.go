package assetcatalog

// Every test of this package runs with both proofs on: a write that is not adopted is compared against a full
// copy of the live catalog taken before it, and the records a write noted against a comparison of everything.
func init() { checkCandidates = true }
