//go:build windows

package main

import "testing"

// Reading the whole LocalMachine Root store ends at its end, not with an error: the end of an enumeration
// (CRYPT_E_NOT_FOUND) must not be mistaken for a read that stopped part-way, which machineRootStoreDERs now
// reports as an error so the tool CA file is not rewritten from part of the store.
func TestTheWholeMachineRootStoreIsReadWithoutError(t *testing.T) {
	roots, err := machineRootStoreDERs()
	if err != nil {
		t.Fatalf("reading the LocalMachine Root store: %v", err)
	}
	if len(roots) < 5 {
		t.Fatalf("read %d certificates from the LocalMachine Root store; a Windows machine has dozens", len(roots))
	}
}
