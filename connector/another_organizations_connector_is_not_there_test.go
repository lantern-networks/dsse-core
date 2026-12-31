package connector

import (
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// Renaming or removing a Connector by an identifier that is another organization's was answered "belongs to
// another tenant", and one that does not exist "absent": an administrator learned which identifiers another
// organization's Connectors have. Both are answered as one that is not there, and nothing is changed.
func TestAnotherOrganizationsConnectorIsNotThere(t *testing.T) {
	r := NewRegistry()
	if _, err := r.Register(model.ConnectorRegistration{ID: "conn-1", TenantID: "tenant_a", PrivateBaseURL: "http://127.0.0.1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"conn-1", "conn-nobody-has"} {
		if _, found, err := r.SetDisplayNameForTenant("tenant_b", id, "mine now"); found || err != nil {
			t.Errorf("renaming %s as another organization: found=%v err=%v", id, found, err)
		}
		if removed, err := r.RemoveForTenant("tenant_b", id); removed || err != nil {
			t.Errorf("removing %s as another organization: removed=%v err=%v", id, removed, err)
		}
	}
	held, ok := r.Get("conn-1")
	if !ok || held.TenantID != "tenant_a" || DisplayName(held) == "mine now" {
		t.Fatalf("the Connector was changed: %+v (%v)", held, ok)
	}
	// Its own organization renames and removes it.
	if _, found, err := r.SetDisplayNameForTenant("tenant_a", "conn-1", "branch"); !found || err != nil {
		t.Fatalf("its own organization could not rename it: found=%v err=%v", found, err)
	}
	if removed, err := r.RemoveForTenant("tenant_a", "conn-1"); !removed || err != nil {
		t.Fatalf("its own organization could not remove it: removed=%v err=%v", removed, err)
	}
}
