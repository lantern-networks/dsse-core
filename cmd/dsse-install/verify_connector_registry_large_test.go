package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An organization with many devices and no connector yet: its device list is larger than 1 MiB, and it must
// still be read as "no connector was ever admitted", not as "could not be read".
func TestTheAdmittedConnectorsAreReadFromADeviceListOfAnySize(t *testing.T) {
	var body strings.Builder
	body.WriteString(`{"devices":[`)
	for i := 0; i < 20000; i++ {
		if i > 0 {
			body.WriteString(",")
		}
		fmt.Fprintf(&body, `{"identity":"fleet-%06d","enabled":true,"note":"LAPTOP-%06d","kind":"device"}`, i, i)
	}
	body.WriteString(`,{"identity":"site-hq","enabled":true,"kind":"connector"}]}`)
	if body.Len() < 1<<20 {
		t.Fatalf("the list is only %d bytes", body.Len())
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body.String()))
	}))
	defer server.Close()
	count, known := connectorsTheDeploymentHasAdmitted(server.Client(), server.URL, "", []string{"tenant_a"})
	if !known || count != 1 {
		t.Fatalf("a device list of %d bytes was read as known=%v with %d connector(s); want it read whole, with 1", body.Len(), known, count)
	}
}
