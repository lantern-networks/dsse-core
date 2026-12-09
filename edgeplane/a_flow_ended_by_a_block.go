package edgeplane

import (
	"context"
	"time"
)

// a_flow_ended_by_a_block.go — an administrator's block reaches the request the Edge has already decrypted.
//
// ★★★ THE BLOCK STOPPED THE TUNNEL'S FLOW AND NOT THE REQUEST INSIDE IT (2026-12-07, seventh review). A steered
// HTTPS flow is decrypted by a server of its own (interception.serve), and each request it reads is forwarded
// under a context deliberately cut off from the request's cancellation — a client that finishes sending and
// waits for its reply cancels the request's context, and the reply must still be fetched (see
// BuildNetworkExtensionLabTLSForwardRequest). That cut also cut the block: a request authorised and waiting on
// its audit record when the administrator blocked the device was sent upstream when the wait ended. The device
// could no longer read the answer; the destination had already carried out the request.
//
// The two ends are different things and travel separately. The device finishing its side is the request
// context's cancellation, and stays cut off. The Edge ending the flow is this channel, carried from the tunnel
// (MuxVirtualConn.Ended) through the context a flow is opened under, onto the route, and into the context every
// forwarded request runs under.

type flowEndedKey struct{}

// WithFlowEnded returns ctx carrying the channel that is closed when the Edge ends the flow.
func WithFlowEnded(ctx context.Context, ended <-chan struct{}) context.Context {
	if ended == nil {
		return ctx
	}
	return context.WithValue(ctx, flowEndedKey{}, ended)
}

// FlowEndedFromContext is the channel WithFlowEnded put there, or nil.
func FlowEndedFromContext(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	ended, _ := ctx.Value(flowEndedKey{}).(<-chan struct{})
	return ended
}

// endedByBlock is a context that carries its parent's values, is NOT cancelled when its parent is, and IS
// cancelled when ended is closed.
type endedByBlock struct {
	values context.Context
	ended  <-chan struct{}
}

func (endedByBlock) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c endedByBlock) Done() <-chan struct{}     { return c.ended }
func (c endedByBlock) Value(key any) any         { return c.values.Value(key) }
func (c endedByBlock) Err() error {
	select {
	case <-c.ended:
		return context.Canceled
	default:
		return nil
	}
}

// cutOffFromTheRequestButNotFromABlock is the context a decrypted request is forwarded under: the request's
// values, without its cancellation, ending when the Edge ends the flow. With no such channel it is
// context.WithoutCancel, as before.
func cutOffFromTheRequestButNotFromABlock(request context.Context, ended <-chan struct{}) context.Context {
	if ended == nil {
		return context.WithoutCancel(request)
	}
	return endedByBlock{values: request, ended: ended}
}
