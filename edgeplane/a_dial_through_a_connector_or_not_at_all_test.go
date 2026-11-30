package edgeplane

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tunnel"
)

type noTunnels struct{}

func (noTunnels) Get(string) (*tunnel.Session, bool) { return nil, false }

// The connector-aware dialer falls back to dialling the destination itself when no connector fronts it, and when
// the route could not be looked up at the moment of the dial. A caller that asked for a connection through a
// connector or none gets none in both cases, and is not told a connector carried anything.
func TestADialAskedToGoThroughAConnectorIsNotMadeDirectly(t *testing.T) {
	for name, resolve := range map[string]ConnectorResolveFunc{
		"the route could not be looked up": func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
			return model.ConnectorRegistration{}, false, errors.New("the registry did not answer")
		},
		"no connector fronts the name": func(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
			return model.ConnectorRegistration{}, false, nil
		},
	} {
		direct := 0
		base := func(context.Context, string, string) (net.Conn, error) {
			direct++
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		}
		dial := ConnectorEgressDialContext(base, resolve, noTunnels{}, "kaede", "region-a", nil, nil, nil)

		// Asked the ordinary way, the fallback is what it was.
		if c, err := dial(context.Background(), "tcp", "intranet.kaede.internal:443"); err != nil {
			t.Fatalf("%s: the ordinary dial changed: %v", name, err)
		} else {
			_ = c.Close()
		}
		if direct != 1 {
			t.Fatalf("%s: the ordinary dial was made %d time(s) directly, want 1", name, direct)
		}

		ctx, only := WithConnectorOnlyDial(context.Background())
		c, err := dial(ctx, "tcp", "intranet.kaede.internal:443")
		if err == nil {
			_ = c.Close()
			t.Fatalf("%s: a connection that had to go through a connector was dialled directly", name)
		}
		if direct != 1 {
			t.Fatalf("%s: the destination was dialled directly before the refusal", name)
		}
		if only.Carried() {
			t.Fatalf("%s: the dial says a connector carried a connection that was never made", name)
		}
	}
}
