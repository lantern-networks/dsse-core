package main

import (
	"crypto/tls"
	"net/http"
)

// agentPlaneConns is the live-connection registry of the agent-plane door, set once in main before anything
// serves (the same registry as the (T) listener's). Nil means connections on this door are not tracked.
var agentPlaneConns *transportConnRegistry

// The generated deployment uses the main agent door, so its handshake and
// HTTP dispatch must apply the same enrollment/recovery rules as (T).
//
// ★★★ AND THE SAME RECORD OF WHO IS CONNECTED (2026-12-07). The (T) listener has registered every admitted
// connection under its identity since July, so that an administrator's block closes the tunnels a device
// already holds and not only the ones it opens next. The agent plane was folded onto this door afterwards, and
// the registry was not brought with it: on every deployment the installer builds, a block refused a device's
// next handshake and left its open tunnels carrying traffic, and a certificate's end — enforced at the
// handshake — never reached a connection that was already up (measured: fifty minutes past expiry on a
// Windows device, 2026-12-06). agentPlaneConns is the same registry the (T) listener and the admin block use;
// wrapAgentPlaneListener puts it under this door's raw connections, and the handshake below registers them.
func mainEdgeListenerClientTLSConfig(base *tls.Config, door string) *tls.Config {
	out := base.Clone()
	out.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if door == "agent-plane" {
			if portal := browserPortalConfigFor(base, hello); portal != nil {
				return portal, nil
			}
			if recovery := recoveryConfigFor(base, hello); recovery != nil {
				return recovery, nil
			}
			if enrollment := enrolmentConfigFor(base, hello); enrollment != nil {
				return enrollment, nil
			}
		}
		per := base.Clone()
		per.GetConfigForClient = nil
		if current := edgeClientCAPool(); current != nil {
			per.ClientAuth = tls.VerifyClientCertIfGiven
			per.ClientCAs = current
			if door == "agent-plane" {
				admission, reg, raw := agentDoorAdmission, agentPlaneConns, hello.Conn
				per.VerifyConnection = func(cs tls.ConnectionState) error {
					if admission != nil {
						if err := admission(cs); err != nil {
							return err
						}
					}
					return trackAdmittedConnection(reg, raw, cs)
				}
			}
		}
		return per, nil
	}
	return out
}
func mainEdgeListenerHandlerForDoor(door string, handler http.Handler) http.Handler {
	if door == "agent-plane" {
		return renewalRecoveryAwareHandler(handler)
	}
	return handler
}
