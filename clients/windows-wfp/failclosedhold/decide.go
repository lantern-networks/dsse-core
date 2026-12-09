package failclosedhold

// Decide answers whether a version change on this endpoint must place the hold, and says why in words an
// installer log can carry.
//
// steered is false only when this endpoint has never had an agent that could steer it: no device identity
// was ever enrolled, and the agent is not running. ★ SUCH AN ENDPOINT GETS NO HOLD (2026-12-06). Before
// enrolment nothing is redirected or blocked, so there is nothing to keep closed — and the agent does not
// start until somebody starts it to enrol, so nothing would ever arm and lift the hold. Found before the
// 0.5.0 -> 0.5.1 walk on an endpoint installed without enrolling: the upgrade would have cut it off from the
// network until a person ran --mode recover.
//
// postureKnown is false when the installed profile could not be read or verified. That is answered with the
// hold, not without it: the Console's default is fail-closed, a hold that turns out to be unnecessary costs a
// fail-open endpoint a minute or two of no network, and leaving a fail-closed endpoint open for that minute
// is the failure this package exists for. The reason says so, so it is never silent.
func Decide(steered, postureKnown, failOpen bool) (hold bool, reason string) {
	switch {
	case !steered:
		return false, "this endpoint has never been enrolled and its agent is not running: nothing is steered " +
			"or blocked here yet, so there is nothing to keep closed, and no agent would arm to lift a hold"
	case !postureKnown:
		return true, "the installed posture could not be read, so this endpoint is treated as fail-closed " +
			"(the Console's default): nothing leaves this machine until the new agent has armed"
	case failOpen:
		return false, "this endpoint is fail-open: while the agent is replaced its traffic goes out directly, " +
			"as it does whenever the agent is not running"
	default:
		return true, "this endpoint is fail-closed: nothing leaves this machine until the new agent has armed"
	}
}
