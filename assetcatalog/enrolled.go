package assetcatalog

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

// EnrolledDevice is a minimal descriptor of a device from the enrolled inventory, used to auto-populate the
// catalog so steered devices appear without manual entry. Identity is the stable, verified device identity.
type EnrolledDevice struct {
	Identity string // stable device identity (enrolled inventory / device cert) — becomes the read-only Identity
	Name     string // hostname / display name → default alias on first sync
	Platform string // "macos" | "windows"
	// NotADevice keeps an entry that is not a device where it is, out of every group condition (Endpoint).
	NotADevice bool
}

// enrolledEndpointID derives a stable endpoint id from a device identity, so re-syncing the same device
// updates its endpoint rather than duplicating it.
func enrolledEndpointID(identity string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(identity))))
	return "enrolled-" + hex.EncodeToString(sum[:10])
}

// SyncEnrolledEndpoints upserts each enrolled device as a steered endpoint (source=enrolled). It is
// idempotent (keyed by a stable id from Identity): on re-sync it refreshes the device's platform/identity
// but KEEPS an operator-set alias and any group membership (membership lives on groups, not endpoints), so
// auto-population never clobbers admin edits. Returns the synced endpoints.
func (s *Store) SyncEnrolledEndpoints(tenantID string, devices []EnrolledDevice, now time.Time) []Endpoint {
	out := make([]Endpoint, 0, len(devices))
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return out
	}
	for _, d := range devices {
		identity := strings.TrimSpace(d.Identity)
		if identity == "" {
			continue
		}
		id := enrolledEndpointID(identity)
		alias := strings.TrimSpace(d.Name)
		if alias == "" {
			alias = identity
		}

		e, err := s.syncEnrolledEndpoint(Endpoint{
			ID:         id,
			TenantID:   tenantID,
			Alias:      alias,
			Kind:       KindSteeredDevice,
			Platform:   strings.TrimSpace(d.Platform),
			Steered:    true,
			Identity:   identity,
			Source:     SourceEnrolled,
			NotADevice: d.NotADevice,
		})
		if err == nil {
			out = append(out, e)
		}
	}
	return out
}

// FollowEnrolledDevices makes an organization's enrolled endpoints the devices given. Each one is added or brought
// up to date as SyncEnrolledEndpoints does; an enrolled endpoint whose device is not given is removed when remove
// says so for its identity. Endpoints an administrator added, the groups that name an endpoint, and a name an
// administrator gave a device are kept: a device that comes back is listed under that name and in those groups
// again. Reports whether any endpoint was added, changed or removed.
func (s *Store) FollowEnrolledDevices(tenantID string, devices []EnrolledDevice, remove func(identity string) bool, now time.Time) bool {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return false
	}
	s.mu.Lock()
	before := s.derivedGeneration
	s.mu.Unlock()
	s.SyncEnrolledEndpoints(tenantID, devices, now)
	given := map[string]bool{}
	for _, d := range devices {
		if identity := strings.TrimSpace(d.Identity); identity != "" {
			given[enrolledEndpointID(identity)] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, e := range s.endpoints[tenantID] {
		if e.Source != SourceEnrolled || given[id] || remove == nil || !remove(e.Identity) {
			continue
		}
		// The name the device was listed under is released unless an administrator gave it, which stays the
		// device's (and is what the stored catalog holds for it).
		if e.Alias != "" && s.aliases[tenantID][e.Alias] == id && s.enrolledAliases[tenantID][id] != e.Alias {
			delete(s.aliasesToChange(tenantID), e.Alias)
			s.touch(rowAlias, tenantID, e.Alias)
		}
		delete(s.endpointsToChange(tenantID), id)
		s.touch(rowEndpoint, tenantID, id)
		s.derivedGeneration++
	}
	return s.derivedGeneration != before
}

// SetEnrolledPlatform sets the platform of the enrolled device an organization lists under identity, and reports
// whether that changed it. Nothing else of the catalog is read or written: an OS a device reported is that one row
// (review R8-6 of 0.5.2: it brought every organization's devices up to date). A row that is not a device is left.
func (s *Store) SetEnrolledPlatform(tenantID, identity, platform string) bool {
	tenantID, platform = strings.TrimSpace(tenantID), strings.TrimSpace(platform)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.endpoints[tenantID][enrolledEndpointID(identity)]
	if !ok || e.Source != SourceEnrolled || e.NotADevice || e.Platform == platform {
		return false
	}
	e.Platform = platform
	before := s.derivedGeneration
	if _, err := s.upsertEndpointLocked(e); err != nil {
		return false
	}
	return s.derivedGeneration != before
}

// TenantsWithEnrolledEndpoints names the organizations the catalog lists an enrolled device for.
func (s *Store) TenantsWithEnrolledEndpoints() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for tenant, byID := range s.endpoints {
		for _, e := range byID {
			if e.Source == SourceEnrolled {
				out = append(out, tenant)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// Inventory identity/platform and an operator alias are read and published under
// one lock so a concurrent list sync cannot overwrite a confirmed rename.
func (s *Store) syncEnrolledEndpoint(e Endpoint) (Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.endpoints[e.TenantID][e.ID]; ok {
		e.Alias = current.Alias
	}
	if alias, ok := s.enrolledAliases[e.TenantID][e.ID]; ok {
		e.Alias = alias
	}
	return s.upsertEndpointLocked(e)
}
