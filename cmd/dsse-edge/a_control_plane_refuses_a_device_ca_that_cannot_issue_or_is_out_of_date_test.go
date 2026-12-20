package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/tenantca"
)

// A control plane holds no device trust store, and it is where a generated deployment saves device CA
// registrations. There the PEM only had to parse: a device's own certificate or an expired CA was saved and
// carried to every DSSE Edge. It is refused now with the rule the device-facing server applies, on both ways a
// control plane saves a registration, and a CA that meets the rule is still accepted.
func TestAControlPlaneWithoutADeviceTrustStoreRefusesALeafAndAnExpiredCAAndAcceptsAValidCA(t *testing.T) {
	for _, shape := range []struct {
		name   string
		shared bool
	}{{"shared author", true}, {"registry file on this node", false}} {
		t.Run(shape.name, func(t *testing.T) {
			handler, registry, _, path := tenantCARoutesForTest(t)
			previousShared, previousCP := tenantCARegistryShared, edgeIsControlPlane
			t.Cleanup(func() { tenantCARegistryShared, edgeIsControlPlane = previousShared, previousCP })
			var stored *transactionalCAFixture
			if shape.shared {
				stored = &transactionalCAFixture{}
				tenantCARegistryShared = stored
			} else {
				tenantCARegistryShared = nil
			}
			edgeIsControlPlane = true
			deviceClientCAs = nil // the harness puts the previous value back

			caKey, caPEM := tenantCATestCAWithKey(t, "Northwind Device CA")
			leaf := deviceLeafSignedBy(t, caKey, caPEM, "laptop-1")
			leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
			_, expiredPEM, _ := deviceCAValidFor(t, "Lapsed Device CA", -48*time.Hour, -time.Hour)
			_, futurePEM, _ := deviceCAValidFor(t, "Tomorrow's Device CA", 24*time.Hour, 48*time.Hour)

			for _, refused := range []struct {
				name, pem, code, says string
			}{
				{"a device's own certificate", string(leafPEM), tenantca.CACodeNotACA, "is not a CA certificate"},
				{"an expired CA", string(expiredPEM), tenantca.CACodeExpired, "expired on"},
				{"a CA that is not valid yet", string(futurePEM), tenantca.CACodeNotYetValid, "is not valid until"},
				{"a valid CA together with a device's own certificate", string(caPEM) + string(leafPEM), tenantca.CACodeNotACA, "is not a CA certificate"},
			} {
				res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
					map[string]string{"tenant_id": "tenant_northwind", "ca_pem": refused.pem})
				if res.Code != http.StatusBadRequest {
					t.Fatalf("%s: HTTP %d, want 400 — %s", refused.name, res.Code, res.Body.String())
				}
				var got map[string]string
				if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
					t.Fatalf("%s: decode: %v", refused.name, err)
				}
				if got["code"] != refused.code || got["field"] != "ca_pem" || !strings.Contains(got["error"], refused.says) {
					t.Fatalf("%s: the refusal must carry code %q and say what is wrong: %v", refused.name, refused.code, got)
				}
				if n := len(registry.Registrations()); n != 0 {
					t.Fatalf("%s: refused, but %d registration(s) are live", refused.name, n)
				}
				if shape.shared && stored.raw != nil {
					t.Fatalf("%s: refused, but written to the shared registry: %s", refused.name, stored.raw)
				}
				if !shape.shared {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatalf("%s: refused, but the registry file was written (%v)", refused.name, err)
					}
				}
			}

			res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
				map[string]string{"tenant_id": "tenant_northwind", "ca_pem": string(caPEM)})
			if res.Code != http.StatusCreated {
				t.Fatalf("a valid CA: HTTP %d, want 201 — %s", res.Code, res.Body.String())
			}
			if registry.Registrations()["tenant_northwind"] != 1 {
				t.Fatalf("a valid CA was accepted but not registered: %v", registry.Registrations())
			}
		})
	}
}

// The device-facing server answers in the same words and with the same code, so a screen does not have to
// tell the two kinds of node apart, and its trust set is left as it was.
func TestTheDeviceFacingServerRefusesALeafWithTheSameCode(t *testing.T) {
	handler, registry, trust, _ := tenantCARoutesForTest(t)
	caKey, caPEM := tenantCATestCAWithKey(t, "Acme Device CA")
	leaf := deviceLeafSignedBy(t, caKey, caPEM, "laptop-2")
	before, serial := trust.Current()

	res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
		map[string]string{"tenant_id": "tenant_acme", "ca_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))})
	if res.Code != http.StatusBadRequest {
		t.Fatalf("HTTP %d, want 400 — %s", res.Code, res.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["code"] != tenantca.CACodeNotACA {
		t.Fatalf("code = %q, want %q: %v", got["code"], tenantca.CACodeNotACA, got)
	}
	if after, afterSerial := trust.Current(); after != before || afterSerial != serial || len(registry.Registrations()) != 0 {
		t.Fatal("a refused certificate changed the device trust set or the registry")
	}
}

// deviceCAValidFor makes a CA whose validity runs from now+from to now+until.
func deviceCAValidFor(t *testing.T, cn string, from, until time.Duration) (*x509.Certificate, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(from),
		NotAfter:              now.Add(until),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}
