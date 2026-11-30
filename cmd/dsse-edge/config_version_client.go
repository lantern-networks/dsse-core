package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	configversion "github.com/lantern-networks/dsse-core/configversion"
)

// shipConfigVersionToCP records a version of an Edge-side admin resource on the control plane (best-effort).
// A failure is logged but never fails the admin change (the change already applied). actor preserves the
// original admin's identity.
func shipConfigVersionToCP(r *http.Request, client *cpConfigVersionClient, resourceType, resourceID, action, note string, payload any) {
	if client == nil {
		return
	}
	actor := "admin"
	if identity, ok := adminIdentityFromRequest(r); ok && strings.TrimSpace(identity.PrincipalID) != "" {
		actor = identity.PrincipalID
	}
	if err := client.Ship(r, resourceType, resourceID, action, actor, note, payload); err != nil {
		log.Printf("WARNING: ship config version (%s/%s) to control plane failed: %v", resourceType, resourceID, err)
	}
}

// cpConfigVersionClient lets the zero-DB enforcing Edge record + read config versions on the control plane
// (which owns the durable config_versions store). The Edge ships a version whenever it applies an
// admin-managed change (e.g. tenant-restriction) and reads history / a snapshot to roll back. Reuses the
// CP→Edge sync channel (control-plane URL + admin bearer + pinned CA).
// cpConfigVersionClient ships and reads, at the control plane, the versions of what an administrator changes at
// this Edge.
//
// ★ WITH THAT ADMINISTRATOR'S CREDENTIAL, NOT THE FLEET'S (fifteenth review of 2026-11-20). These are writes of an
// administrator's — a version an Edge later rolls back to is applied as it reads — and the fleet's credential, a
// secret every Edge holds, is answered on the routes Edges call and no other. The request that made the change
// carries the credential the control plane resolved it with (admin_session_authority.go), and that is what
// records it there: attributed to the person, and refused to whoever is not one.
type cpConfigVersionClient struct {
	url    string
	client *http.Client
}

type configVersionRecordRequest struct {
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Action       string          `json:"action"`
	Actor        string          `json:"actor"`
	Note         string          `json:"note"`
	Payload      json.RawMessage `json:"payload"`
}

func (c *cpConfigVersionClient) do(r *http.Request, method, path string, body any, out any) error {
	if r == nil {
		return fmt.Errorf("a configuration version is recorded with an administrator's credential, and there is no administrator's request")
	}
	// ★ AN ADMINISTRATOR'S CREDENTIAL GOES OVER HTTPS ONLY (sixteenth review of 2026-11-20). The address is the
	// configuration source's, which an operator can give as http; the fleet's credential went there as configured,
	// and a person's is not sent in the clear. No redirect is followed either (the client's), so it reaches no other.
	target := strings.TrimRight(c.url, "/") + path
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.url)), "https://") {
		return fmt.Errorf("the control plane %q is not https, and an administrator's credential is not sent to it", c.url)
	}
	// What the administrator presented, and nothing else: a request that presented nothing (a lab run without
	// authentication) asks with nothing, and the control plane decides — and the organization they act in, which
	// the control plane resolves as it would for them (sixteenth review: the history of a customer's organization,
	// opened by an operator acting in it, was looked for in the operator's own).
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	adminToken := strings.TrimSpace(r.Header.Get("x-admin-token"))
	operateTenant := strings.TrimSpace(r.Header.Get("X-Operate-Tenant"))
	session, _ := r.Cookie("admin_session")
	ctx := r.Context()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rdr)
	if err != nil {
		return err
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	if adminToken != "" {
		req.Header.Set("x-admin-token", adminToken)
	}
	if operateTenant != "" {
		req.Header.Set("X-Operate-Tenant", operateTenant)
	}
	if session != nil && strings.TrimSpace(session.Value) != "" {
		req.Header.Set("Cookie", "admin_session="+session.Value)
		if csrf := strings.TrimSpace(r.Header.Get("x-csrf-token")); csrf != "" {
			req.Header.Set("x-csrf-token", csrf)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("control plane %s %s: %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Ship records a version on the control plane (best-effort caller). actor preserves the original admin.
func (c *cpConfigVersionClient) Ship(r *http.Request, resourceType, resourceID, action, actor, note string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.do(r, http.MethodPost, "/admin/config-versions",
		configVersionRecordRequest{ResourceType: resourceType, ResourceID: resourceID, Action: action, Actor: actor, Note: note, Payload: raw}, nil)
}

// versionsPath is where the versions of a resource are read. A certificate's are not here: they are kept by the node
// that serves it (a_certificates_history_stays_on_its_node.go).
func versionsPath(resourceType, resourceID string) string {
	return "/admin/config-versions/" + url.PathEscape(resourceType) + "/" + url.PathEscape(resourceID)
}

// List returns the version history (newest first) for a resource.
func (c *cpConfigVersionClient) List(r *http.Request, resourceType, resourceID string) ([]configversion.Version, error) {
	var out struct {
		Versions []configversion.Version `json:"versions"`
	}
	if err := c.do(r, http.MethodGet, versionsPath(resourceType, resourceID), nil, &out); err != nil {
		return nil, err
	}
	return out.Versions, nil
}

// Get returns a specific version's snapshot.
func (c *cpConfigVersionClient) Get(r *http.Request, resourceType, resourceID string, versionNo int64) (configversion.Version, bool, error) {
	var v configversion.Version
	err := c.do(r, http.MethodGet, fmt.Sprintf("%s/%d", versionsPath(resourceType, resourceID), versionNo), nil, &v)
	if err != nil {
		if strings.Contains(err.Error(), ": 404:") {
			return configversion.Version{}, false, nil
		}
		return configversion.Version{}, false, err
	}
	return v, true, nil
}

// recordConfigVersion appends a config version when versioning is enabled (control plane). Best-effort: a
// recording failure is logged but never fails the admin operation (the config change already succeeded).
func recordConfigVersion(r *http.Request, store configversion.Store, resourceType, resourceID, action, note string, payload any) {
	recordConfigVersionForTenant(r, store, adminTenantIDFromRequest(r), resourceType, resourceID, action, note, payload)
}

// The target must already be authorized by the route, including an operator's
// explicit body tenant when it differs from the current request context.
func recordConfigVersionForTenant(r *http.Request, store configversion.Store, tenantID, resourceType, resourceID, action, note string, payload any) {
	if store == nil {
		return
	}
	actor := "admin"
	if identity, ok := adminIdentityFromRequest(r); ok {
		if strings.TrimSpace(identity.PrincipalID) != "" {
			actor = identity.PrincipalID
		} else if strings.TrimSpace(identity.APITokenID) != "" {
			actor = "api-token:" + identity.APITokenID
		}
	}
	if _, err := store.Record(r.Context(), tenantID, resourceType, resourceID, action, actor, note, payload); err != nil {
		log.Printf("WARNING: record config version (%s/%s) failed: %v", resourceType, resourceID, err)
	}
}
