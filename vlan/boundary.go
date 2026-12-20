// Package vlan implements VLAN boundary enforcement: VLAN/Subnet object definitions + inter-VLAN boundary
// policies (source class -> dest class, service family, observe|warn|deny) and a policy export to an existing
// firewall / L3 / router. Enforcement at the VLAN boundary is done by the firewall/L3 consuming the export
// (or a later network-enforcement connector); the Edge is the policy authority, not the inline PEP for
// VLAN-originated traffic.
package vlan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/model"
)

var validClass = map[string]bool{"managed_endpoint": true, "unmanaged_endpoint": true, "server": true, "management": true}
var validMode = map[string]bool{"observe": true, "warn": true, "deny": true}

// Store holds VLAN objects + inter-VLAN boundary policies with a monotonic config generation. As a separate
// store, its generation folds into the config bundle's aggregate (the sum of per-store generations), so any
// mutation advances the bundle generation and config-pulling Edges re-pull.
//
// ★ EACH ORGANIZATION HAS ITS OWN IDS (0.4.3 acceptance, 2026-11-15). Definitions were kept by their id alone, so an
// id one organization had used could not be used by another, and the other was told the definition was absent.
// They are kept by organization and id (definitionKey); a definition with no organization — the deployment's own,
// from before per-organization Networks — is visible to every organization, and an organization's own definition of
// the same id is the one that organization means.
type Store struct {
	mu         sync.RWMutex
	objects    map[string]model.VLANObject
	policies   map[string]model.VLANBoundaryPolicy
	generation atomic.Uint64
	// persister, when set, makes the Named Networks (VLAN objects) + boundary policies DURABLE: they survive an
	// Edge restart/recreate instead of being wiped (they used to be in-memory only, so the Networks catalog went
	// empty on every rebuild). Nil = in-memory only.
	persister blobstore.Persister
	// A failed file save may have replaced the file before durability could be
	// confirmed. A later no-op must still confirm the accepted live snapshot.
	persistenceDirty bool
}

// vlanPersistSnapshot is the on-disk shape: the full object + policy sets.
type vlanPersistSnapshot struct {
	Objects  map[string]model.VLANObject         `json:"objects"`
	Policies map[string]model.VLANBoundaryPolicy `json:"policies"`
}

// definitionKey is where a definition is kept: its organization and its id.
func definitionKey(tenantID, id string) string {
	return strings.TrimSpace(tenantID) + "\x00" + strings.TrimSpace(id)
}

// NewStore returns an empty VLAN boundary store.
func NewStore() *Store {
	return &Store{objects: map[string]model.VLANObject{}, policies: map[string]model.VLANBoundaryPolicy{}}
}

// SetPersister enables durable persistence (Named Networks + boundary policies survive a restart). It loads any
// prior snapshot immediately, then every mutation re-saves the full set. Nil disables persistence.
// Persisted says whether this store is backed by durable storage. It answers a question a DISTRIBUTOR has to
// ask before telling anyone its set is empty: an in-memory store that has just restarted is empty for a reason
// that is not "there are none", and a receiver cannot tell the two apart from the payload alone.
func (s *Store) Persisted() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.persister != nil
}

func (s *Store) SetPersister(p blobstore.Persister) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == nil {
		s.persister = nil
		s.persistenceDirty = false
		return nil
	}
	data, err := p.Load()
	if err != nil {
		return err
	}
	if len(data) != 0 {
		snap, err := decodeSnapshot(data)
		if err != nil {
			return err
		}
		s.adoptLocked(snap)
	}
	s.persister = p
	s.persistenceDirty = false
	return nil
}

// OnPersistError reports storage failures to the host in addition to returning them.
var OnPersistError func(error)

// ErrPersistence means the mutation could not be confirmed in storage. The prior
// live state is retained; an unconfirmed write may already have replaced the file.
var ErrPersistence = errors.New("network storage unconfirmed")

func (s *Store) saveCandidateLocked(objects map[string]model.VLANObject, policies map[string]model.VLANBoundaryPolicy) error {
	if s.persister == nil {
		return nil
	}
	if _, shared := s.persister.(sharedPersister); shared {
		return fmt.Errorf("%w: whole snapshot replacement of shared authority is forbidden", ErrPersistence)
	}
	data, err := json.Marshal(vlanPersistSnapshot{Objects: objects, Policies: policies})
	if err == nil {
		err = s.persister.Save(data)
	}
	if err != nil && !(errors.Is(err, blobstore.ErrSavedWithoutAtomicity) && !errors.Is(err, blobstore.ErrDurabilityUnconfirmed)) {
		s.persistenceDirty = true
		s.reportPersistError(err)
		return fmt.Errorf("%w: %v", ErrPersistence, err)
	}
	s.persistenceDirty = false
	return nil
}

func (s *Store) reportPersistError(err error) {
	if OnPersistError != nil {
		OnPersistError(err)
	}
}

// ConfigGeneration returns the monotonic VLAN config version (bumped on each mutation).
func (s *Store) ConfigGeneration() uint64 {
	if s == nil {
		return 0
	}
	return s.generation.Load()
}

// ReplaceAll atomically replaces the WHOLE VLAN object + boundary-policy set under one lock (config
// distribution: a config-pulling Edge swaps in the control plane's authoritative set). Entries without an id
// are skipped. Saves before publishing and advancing the generation.
func (s *Store) ReplaceAll(objects []model.VLANObject, policies []model.VLANBoundaryPolicy) error {
	if s == nil {
		return nil
	}
	objMap := make(map[string]model.VLANObject, len(objects))
	for _, o := range objects {
		if strings.TrimSpace(o.ID) == "" {
			continue
		}
		objMap[definitionKey(o.TenantID, o.ID)] = o
	}
	polMap := make(map[string]model.VLANBoundaryPolicy, len(policies))
	for _, p := range policies {
		if strings.TrimSpace(p.ID) == "" {
			continue
		}
		polMap[definitionKey(p.TenantID, p.ID)] = p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.saveCandidateLocked(objMap, polMap); err != nil {
		return err
	}
	s.objects = objMap
	s.policies = polMap
	s.generation.Add(1)
	return nil
}

// InvalidSubnetError refuses a network one of whose subnets is not a network range. A network was stored with
// whatever was typed as a subnet, and a value that is not a range is carried into the firewall export and the
// sites that use the network as it was. The value is refused as given, not trimmed or rewritten into a range.
type InvalidSubnetError struct {
	Value string
}

func (e InvalidSubnetError) Error() string {
	return fmt.Sprintf("%q is not a subnet: give each subnet as a network range such as 10.20.0.0/16", e.Value)
}

func (s *Store) UpsertObject(o model.VLANObject) (model.VLANObject, error) {
	return s.UpsertObjectContext(context.Background(), o, nil)
}

// UpsertObjectContext checks the existing owner against the latest authoritative row.
// A nil authorize callback is reserved for trusted internal callers.
func (s *Store) UpsertObjectContext(ctx context.Context, o model.VLANObject, authorize func(string) bool) (model.VLANObject, error) {
	if err := validateObject(o); err != nil {
		return model.VLANObject{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(ctx, func(snap *vlanPersistSnapshot) error {
		key := definitionKey(o.TenantID, o.ID)
		if old, ok := snap.Objects[key]; ok && authorize != nil && !authorize(old.TenantID) {
			return ErrNotFound
		}
		snap.Objects[key] = o
		return nil
	})
	if err != nil {
		return model.VLANObject{}, err
	}
	return o, nil
}

// validateObject is what a definition must be to be kept, whether it is created or changed.
func validateObject(o model.VLANObject) error {
	if strings.TrimSpace(o.ID) == "" {
		return fmt.Errorf("vlan object id is required")
	}
	if !validClass[strings.TrimSpace(o.Class)] {
		return fmt.Errorf("invalid class %q (want managed_endpoint|unmanaged_endpoint|server|management)", o.Class)
	}
	if len(o.CIDRs) == 0 {
		return fmt.Errorf("at least one cidr is required")
	}
	for _, cidr := range o.CIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return InvalidSubnetError{Value: cidr}
		}
	}
	return nil
}

// UpdateObjectContext changes the name and subnets (and the class, when one is given) of the definition the
// organization holds under id, and nothing else: its id and organization stay, so the sites that name it keep it.
// It answers ErrNotFound where there is no such definition, rather than creating one, and is validated as a new
// definition is.
func (s *Store) UpdateObjectContext(ctx context.Context, tenantID, id string, change model.VLANObject, authorize func(string) bool) (model.VLANObject, error) {
	if s == nil {
		return model.VLANObject{}, ErrNotFound
	}
	probe := change
	probe.ID = id
	if strings.TrimSpace(probe.Class) == "" {
		probe.Class = "server" // the kept class is checked below; this checks the id and the subnets now
	}
	if err := validateObject(probe); err != nil {
		return model.VLANObject{}, err
	}
	key := definitionKey(tenantID, id)
	var saved model.VLANObject
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(ctx, func(snap *vlanPersistSnapshot) error {
		old, ok := snap.Objects[key]
		if !ok || (authorize != nil && !authorize(old.TenantID)) {
			return ErrNotFound
		}
		next := old
		next.Name = change.Name
		next.CIDRs = append([]string(nil), change.CIDRs...)
		if strings.TrimSpace(change.Class) != "" {
			next.Class = change.Class
		}
		snap.Objects[key] = next
		saved = next
		return nil
	})
	if err != nil {
		return model.VLANObject{}, err
	}
	return saved, nil
}

func (s *Store) UpsertPolicy(p model.VLANBoundaryPolicy) (model.VLANBoundaryPolicy, error) {
	return s.UpsertPolicyContext(context.Background(), p, nil)
}

func (s *Store) UpsertPolicyContext(ctx context.Context, p model.VLANBoundaryPolicy, authorize func(string) bool) (model.VLANBoundaryPolicy, error) {
	if strings.TrimSpace(p.ID) == "" {
		return model.VLANBoundaryPolicy{}, fmt.Errorf("vlan boundary policy id is required")
	}
	if !validClass[strings.TrimSpace(p.SourceClass)] || !validClass[strings.TrimSpace(p.DestClass)] {
		return model.VLANBoundaryPolicy{}, fmt.Errorf("invalid source_class/dest_class")
	}
	mode := strings.TrimSpace(p.Mode)
	if mode == "" {
		mode = "deny"
	}
	if !validMode[mode] {
		return model.VLANBoundaryPolicy{}, fmt.Errorf("invalid mode %q (want observe|warn|deny)", p.Mode)
	}
	p.Mode = mode
	if strings.TrimSpace(p.Status) == "" {
		p.Status = "active"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(ctx, func(snap *vlanPersistSnapshot) error {
		key := definitionKey(p.TenantID, p.ID)
		if old, ok := snap.Policies[key]; ok && authorize != nil && !authorize(old.TenantID) {
			return ErrNotFound
		}
		snap.Policies[key] = p
		return nil
	})
	if err != nil {
		return model.VLANBoundaryPolicy{}, err
	}
	return p, nil
}

func (s *Store) ListObjects() []model.VLANObject {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.VLANObject, 0, len(s.objects))
	for _, o := range s.objects {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].TenantID < out[j].TenantID
	})
	return out
}

// DeleteObject removes the VLAN object (Named Network) with the given id after saving. Reports absence or storage failure. Bumps the
// generation (distributed via the config bundle). Nil-safe. (Boundary policies referencing a deleted object's
// class are unaffected — they key on class, not object id.)
func (s *Store) DeleteObject(tenantID, id string) (bool, error) {
	return s.DeleteObjectContext(context.Background(), tenantID, id, nil)
}

// DeleteObjectContext removes the organization's definition id ("" for one with no organization).
func (s *Store) DeleteObjectContext(ctx context.Context, tenantID, id string, authorize func(string) bool) (bool, error) {
	if s == nil {
		return false, nil
	}
	key := definitionKey(tenantID, id)
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := false
	err := s.mutateLocked(ctx, func(snap *vlanPersistSnapshot) error {
		old, ok := snap.Objects[key]
		if !ok {
			return nil
		}
		if authorize != nil && !authorize(old.TenantID) {
			return ErrNotFound
		}
		delete(snap.Objects, key)
		deleted = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

// GetObject returns the VLAN object (a Named Network — a named CIDR range) the organization means by id: its
// own, or else the deployment's own with no organization ("" asks for that one only). Used by the connector route
// layer to resolve a binding that REFERENCES a Named Network to its CIDRs, so a subnet defined once here is reused
// for connector routing (see docs/unified_network_object_design.md). Nil-safe.
func (s *Store) GetObject(tenantID, id string) (model.VLANObject, bool) {
	if s == nil {
		return model.VLANObject{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if o, ok := s.objects[definitionKey(tenantID, id)]; ok {
		return o, true
	}
	o, ok := s.objects[definitionKey("", id)]
	return o, ok
}

// OwnersOfObject names the organizations that hold a definition id ("" for one with no organization).
func (s *Store) OwnersOfObject(id string) []string {
	if s == nil {
		return nil
	}
	id = strings.TrimSpace(id)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, o := range s.objects {
		if strings.TrimSpace(o.ID) == id {
			out = append(out, strings.TrimSpace(o.TenantID))
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) ListPolicies() []model.VLANBoundaryPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.VLANBoundaryPolicy, 0, len(s.policies))
	for _, p := range s.policies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].TenantID < out[j].TenantID
	})
	return out
}

// ExportedFirewallRule is a normalized, firewall-agnostic rule a firewall / L3 / router (or a network
// enforcement connector) translates to its native syntax. A rule is identified by the three of TenantID,
// PolicyTenantID and PolicyID: each organization has its own policy ids, and a deployment-wide policy is expanded
// once for each organization.
type ExportedFirewallRule struct {
	// TenantID is the organization whose networks the rule's addresses are — with the deployment's own networks
	// (those of no organization); empty when the rule carries the deployment's own networks alone.
	TenantID string `json:"tenant_id"`
	// PolicyTenantID is the organization the policy belongs to; empty for a policy of the whole deployment.
	PolicyTenantID string   `json:"policy_tenant_id"`
	PolicyID       string   `json:"policy_id"`
	SourceClass    string   `json:"source_class"`
	DestClass      string   `json:"dest_class"`
	SourceCIDRs    []string `json:"source_cidrs"`
	DestCIDRs      []string `json:"dest_cidrs"`
	ServiceFamily  string   `json:"service_family"`
	Ports          []int    `json:"ports"`
	Action         string   `json:"action"` // log | log_alert | deny (from observe | warn | deny)
}

// BoundaryExport is the firewall-export document expanded from the active boundary policies.
type BoundaryExport struct {
	SchemaVersion       string                 `json:"schema_version"`
	GeneratedAt         string                 `json:"generated_at"`
	RuleCount           int                    `json:"rule_count"`
	Rules               []ExportedFirewallRule `json:"rules"`
	NoSecretAttestation bool                   `json:"no_secret_attestation"`
}

// BoundaryExportSchemaVersion names the export's form. v2: a rule is one organization's (see ExportedFirewallRule).
const BoundaryExportSchemaVersion = "vlan_boundary_export.v2"

var modeToAction = map[string]string{"observe": "log", "warn": "log_alert", "deny": "deny"}

// BuildBoundaryExport expands active boundary policies into concrete firewall rules by resolving
// source/destination classes to the CIDRs of the matching VLAN objects. Pure function (testable).
//
// ★★ ONE ORGANIZATION'S SUBNETS PER RULE (0.5.0 candidate review). The classes used to be resolved over
// every definition given, whoever owned it: the whole deployment's export put two organizations' subnets into one
// rule — a rule letting one customer's networks reach another's, on the firewall it is applied to. An
// organization's policy resolves over that organization's networks and the deployment's own; a deployment-wide
// policy is expanded once for each organization whose networks it touches (and over the deployment's own networks
// alone when it touches none).
func BuildBoundaryExport(objects []model.VLANObject, policies []model.VLANBoundaryPolicy, generatedAt string) BoundaryExport {
	cidrs := map[string]map[string][]string{} // organization ("" = the deployment's own) -> class -> CIDRs
	var organizations []string
	for _, o := range objects {
		owner, class := strings.TrimSpace(o.TenantID), strings.TrimSpace(o.Class)
		if cidrs[owner] == nil {
			cidrs[owner] = map[string][]string{}
			if owner != "" {
				organizations = append(organizations, owner)
			}
		}
		cidrs[owner][class] = append(cidrs[owner][class], o.CIDRs...)
	}
	sort.Strings(organizations)
	// addresses of a class for an organization: its own networks, then the deployment's own; own says whether
	// the organization has any of its own there.
	addresses := func(organization, class string) (all []string, own bool) {
		if organization != "" {
			all = append(all, cidrs[organization][class]...)
			own = len(all) > 0
		}
		return append(all, cidrs[""][class]...), own
	}
	rules := make([]ExportedFirewallRule, 0, len(policies))
	add := func(p model.VLANBoundaryPolicy, organization string, onlyIfOwn bool) bool {
		src, srcOwn := addresses(organization, strings.TrimSpace(p.SourceClass))
		dst, dstOwn := addresses(organization, strings.TrimSpace(p.DestClass))
		if len(src) == 0 || len(dst) == 0 || (onlyIfOwn && !srcOwn && !dstOwn) {
			return false // a class with no defined VLAN object yields no concrete rule
		}
		rules = append(rules, ExportedFirewallRule{
			TenantID: organization, PolicyTenantID: strings.TrimSpace(p.TenantID), PolicyID: p.ID,
			SourceClass: p.SourceClass, DestClass: p.DestClass,
			SourceCIDRs: src, DestCIDRs: dst,
			ServiceFamily: p.ServiceFamily, Ports: append([]int(nil), p.Ports...),
			Action: modeToAction[p.Mode],
		})
		return true
	}
	for _, p := range policies {
		if strings.TrimSpace(p.Status) != "active" {
			continue
		}
		if owner := strings.TrimSpace(p.TenantID); owner != "" {
			add(p, owner, false)
			continue
		}
		touched := false
		for _, organization := range organizations {
			if add(p, organization, true) {
				touched = true
			}
		}
		if !touched {
			add(p, "", false)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if a.TenantID != b.TenantID {
			return a.TenantID < b.TenantID
		}
		if a.PolicyTenantID != b.PolicyTenantID {
			return a.PolicyTenantID < b.PolicyTenantID
		}
		return a.PolicyID < b.PolicyID
	})
	return BoundaryExport{
		SchemaVersion: BoundaryExportSchemaVersion, GeneratedAt: generatedAt,
		RuleCount: len(rules), Rules: rules, NoSecretAttestation: true,
	}
}

// CountForTenant returns how many Named Networks and boundary policies this store still holds for a tenant.
// It is what a tenant DATA FOOTPRINT reads: a store that cannot be counted cannot appear in the answer, and a
// store that does not appear reads as "there was nothing here" — which is the one thing a footprint must never
// say by accident.
func (s *Store) CountForTenant(tenantID string) (objects int, policies int) {
	if s == nil {
		return 0, 0
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return 0, 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, o := range s.objects {
		if strings.TrimSpace(o.TenantID) == tenantID {
			objects++
		}
	}
	for _, p := range s.policies {
		if strings.TrimSpace(p.TenantID) == tenantID {
			policies++
		}
	}
	return objects, policies
}

// RemoveTenant confirms erasure of every Named Network and boundary policy belonging to a tenant before returning counts.
//
// ★ IT EXISTS BECAUSE "COMPLETELY DELETED" LEFT THEM BEHIND (2026-08-18, measured on the reference deployment).
// A disposable organization was created, given one Named Network, deleted, and then erased. The erasure
// answered complete=true with remaining.total=0 — and the Named Network was still there, with that
// organization's id on it. The footprint counted 34 stores and this was not one of them, so the answer could
// not have been anything else: a store nobody counts contributes nothing to "what is left".
//
// The API is per-tenant rather than per-id on purpose. DeleteObject(id) is what a handler uses; an erasure asks
// a different question — "everything of theirs" — and answering it by listing and filtering at every call site
// is how one call site ends up filtering differently.
func (s *Store) RemoveTenant(tenantID string) (objects int, policies int, err error) {
	return s.RemoveTenantContext(context.Background(), tenantID)
}

func (s *Store) RemoveTenantContext(ctx context.Context, tenantID string) (objects int, policies int, err error) {
	if s == nil {
		return 0, 0, nil
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return 0, 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.mutateLocked(ctx, func(snap *vlanPersistSnapshot) error {
		for id, o := range snap.Objects {
			if strings.TrimSpace(o.TenantID) == tenantID {
				delete(snap.Objects, id)
				objects++
			}
		}
		for id, p := range snap.Policies {
			if strings.TrimSpace(p.TenantID) == tenantID {
				delete(snap.Policies, id)
				policies++
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return objects, policies, nil
}
