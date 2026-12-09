package agentupdate

import "errors"

// NothingChanged marks a Platform.Execute error as one after which the platform has established that nothing
// on the endpoint changed: no installer was launched and nothing the attempt placed was left behind. Run does
// not count such a failure against the version (Journal.RecordNotStarted), so a cause outside the release — a
// file another process has open, a lock held for a moment — is retried on every pass instead of poisoning it.
//
// A platform uses it only when it has checked; an unwrapped error keeps the ordinary count, which is the safe
// direction when the state is not known.
func NothingChanged(err error) error {
	if err == nil {
		return nil
	}
	return &nothingChangedError{err: err}
}

// LeftNothingChanged reports whether err was marked with NothingChanged.
func LeftNothingChanged(err error) bool {
	var n *nothingChangedError
	return errors.As(err, &n)
}

type nothingChangedError struct{ err error }

func (e *nothingChangedError) Error() string { return e.err.Error() }
func (e *nothingChangedError) Unwrap() error { return e.err }
