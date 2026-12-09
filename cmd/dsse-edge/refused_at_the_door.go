package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// refused_at_the_door.go — devices refused at the door because no enrolment names them, though the certificate
// they present is one of this deployment's.
//
// After a restore from a backup that is every device enrolled after the backup was taken: the restored
// enrolment ledger does not name it, so an Edge drops it from admission, and it is refused at the (T) handshake
// with a certificate that verifies perfectly. Its user sees the Edge as broken. An administrator needs the
// names to install those devices again, and only an Edge sees the refusals; so they travel to the control plane
// the way the certificate facts beside them do (device_certificate_fact_ship.go).
//
// Observation only, recorded after the refusal is decided, and nothing reads it to decide anything.

const refusedDeviceStream = "refused_devices.log.jsonl"

type refusedDevice struct {
	Identity string `json:"identity"`
	// TenantID comes from the CA that issued the certificate, never from the device.
	TenantID string `json:"tenant_id,omitempty"`
	// IssuedAt is when the certificate it presents was issued: after a restore, a certificate issued after the
	// backup is a device enrolled after it.
	IssuedAt      string `json:"issued_at"`
	LastRefusedAt string `json:"last_refused_at"`
}

// refusedDevices holds the refusals this process has seen (on an Edge) or been sent (on the control plane).
//
// restart-durability: bounded_buffer — one entry per organization and refused identity, so at most one per
// certificate this deployment's CAs issued. Each is shipped on the shipped-stream spool when first seen and every
// minute after (reshipRefusedDevices), which is where an emitted record lives. An Edge that restarts sees the
// refusal again on the device's next attempt; a control plane that restarts has the list back within one re-ship.
// populated-by: assertion — a refused device keeps dialling and every Edge re-ships what it holds each minute, so
// the list re-converges without anyone acting.
type refusedDevices struct {
	mu sync.Mutex
	by map[string]refusedDevice
}

var refusedAtTheDoor = &refusedDevices{by: map[string]refusedDevice{}}

func refusedDeviceKey(tenant, identity string) string { return tenant + "\x00" + identity }

// observe records a refusal. A device retries, so this runs often; it is shipped when first seen or when its
// certificate changes, and the periodic re-ship carries the rest.
func (r *refusedDevices) observe(identity string, leaf *x509.Certificate, chains [][]*x509.Certificate, now time.Time) {
	identity = strings.TrimSpace(identity)
	if r == nil || identity == "" || leaf == nil {
		return
	}
	d := refusedDevice{Identity: identity, IssuedAt: leaf.NotBefore.UTC().Format(time.RFC3339),
		LastRefusedAt: now.UTC().Format(time.RFC3339)}
	if reg := deviceCertificateTenantRegistry.Load(); reg != nil {
		if tenant, ok := (*reg).TenantForVerifiedChains(chains); ok {
			d.TenantID = tenant
		}
	}
	key := refusedDeviceKey(d.TenantID, identity)
	r.mu.Lock()
	previous, had := r.by[key]
	r.by[key] = d
	r.mu.Unlock()
	if !had || previous.IssuedAt != d.IssuedAt {
		shipRefusedDevice(d)
	}
}

// adopt records a refusal seen elsewhere — a shipped one, on the control plane. The later sighting wins.
func (r *refusedDevices) adopt(d refusedDevice) {
	if r == nil || strings.TrimSpace(d.Identity) == "" {
		return
	}
	key := refusedDeviceKey(d.TenantID, d.Identity)
	r.mu.Lock()
	defer r.mu.Unlock()
	if previous, ok := r.by[key]; ok && previous.LastRefusedAt > d.LastRefusedAt {
		return
	}
	r.by[key] = d
}

// forTenant lists one organization's refused devices, leaving out any that is enrolled now.
func (r *refusedDevices) forTenant(tenant string, enrolledNow func(string) bool) []refusedDevice {
	out := []refusedDevice{}
	if r == nil {
		return out
	}
	r.mu.Lock()
	for _, d := range r.by {
		if d.TenantID == tenant && (enrolledNow == nil || !enrolledNow(d.Identity)) {
			out = append(out, d)
		}
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out
}

func (r *refusedDevices) snapshot() []refusedDevice {
	out := []refusedDevice{}
	if r == nil {
		return out
	}
	r.mu.Lock()
	for _, d := range r.by {
		out = append(out, d)
	}
	r.mu.Unlock()
	return out
}

func shipRefusedDevice(d refusedDevice) {
	writer := deviceCertificateShipWriter.Load()
	if writer == nil {
		return
	}
	row, err := json.Marshal(d)
	if err != nil {
		return
	}
	var fields map[string]any
	if json.Unmarshal(row, &fields) != nil {
		return
	}
	fields["kind"] = "refused_device"
	_ = writer.Append(refusedDeviceStream, fields)
}

// reshipRefusedDevices re-sends every refusal this node holds, with the time it was last seen — a control plane
// that restarted learns them again, and a replay never makes a refusal look newer than it was.
func reshipRefusedDevices() {
	if deviceCertificateShipWriter.Load() == nil {
		return
	}
	for _, d := range refusedAtTheDoor.snapshot() {
		shipRefusedDevice(d)
	}
}

// recordShippedRefusedDevice folds a shipped refusal into the control plane's view.
func recordShippedRefusedDevice(stream string, body []byte) {
	if stream != refusedDeviceStream {
		return
	}
	var d refusedDevice
	if json.Unmarshal(body, &d) != nil || d.Identity == "" {
		return
	}
	refusedAtTheDoor.adopt(d)
}

// registerRefusedDevicesRoute answers which of an organization's devices are refused at the door with a
// certificate of this deployment and no enrolment. The Console lists them after a restore.
func registerRefusedDevicesRoute(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, config serverConfig) {
	mux.HandleFunc("GET /admin/refused-devices", adminEndpoint("admin.endpoints.read", func(w http.ResponseWriter, r *http.Request) {
		tenant := strings.TrimSpace(adminTenantIDFromRequest(r))
		if tenant == "" {
			// Never the devices nobody could place: an organization must be named, as on every route beside it.
			writeError(w, http.StatusForbidden, fmt.Errorf("no organization to answer for"))
			return
		}
		var enrolledNow func(string) bool
		if config.EnrolledLedger != nil {
			enrolledNow = config.EnrolledLedger.IsAdmitted
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": refusedAtTheDoor.forTenant(tenant, enrolledNow)})
	}))
}
