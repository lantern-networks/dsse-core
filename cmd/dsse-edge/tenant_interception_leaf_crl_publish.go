package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/edgeplane"
)

// publishTenantLeafCRL uses the same authenticated Edge-to-CP channel as the
// material fetch. The public CDP itself carries no bearer or client identity.
func (f *tenantTransportMaterialFetcher) publishTenantLeafCRL(interception *edgeplane.NetworkExtensionLabTLSInterception, tenant string) error {
	now := time.Now().UTC()
	fp, der, enabled, err := interception.SignTenantLeafCRL(tenant, now)
	if err != nil || !enabled {
		return err
	}
	if err := f.postTenantLeafCRL(tenant, fp, der); err != nil {
		return err
	}
	return interception.ConfirmTenantLeafCRL(tenant, fp, der, now)
}

// publishCandidateTenantLeafCRL publishes the leaf list of the per-Edge issuer in mat BEFORE it is loaded, and
// answers what confirms it once it is: the issuer signing now goes on signing until the new one can. A nil confirm
// means the new issuer names no list.
func (f *tenantTransportMaterialFetcher) publishCandidateTenantLeafCRL(interception *edgeplane.NetworkExtensionLabTLSInterception,
	mat tenantInterceptionMaterial) (func() error, error) {
	now := time.Now().UTC()
	fp, der, enabled, err := interception.SignCandidateTenantLeafCRL(mat.TenantID, []byte(mat.RootPEM), []byte(mat.ChainPEM), []byte(mat.KeyPEM), now)
	if err != nil || !enabled {
		return nil, err
	}
	if err := f.postTenantLeafCRL(mat.TenantID, fp, der); err != nil {
		return nil, err
	}
	return func() error { return interception.ConfirmTenantLeafCRL(mat.TenantID, fp, der, now) }, nil
}

func (f *tenantTransportMaterialFetcher) postTenantLeafCRL(tenant, fp string, der []byte) error {
	body, err := json.Marshal(map[string]any{"tenant_id": tenant, "issuer_sha256": fp, "der": der})
	if err != nil {
		return err
	}
	endpoint := strings.TrimSuffix(f.currentEndpoint(), "/tenant-edge-material") + "/tenant-inspection-crl"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.token)
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("control plane rejected signed leaf CRL (HTTP %d)", resp.StatusCode)
	}
	return nil
}
