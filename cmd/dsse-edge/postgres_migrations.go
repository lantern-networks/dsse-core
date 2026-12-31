package main

import (
	"fmt"
	"strings"

	migrationstore "github.com/lantern-networks/dsse-core/migrations"
)

const (
	postgresMigrationExportWorkerQueue           = "001"
	postgresMigrationAdminExportJobs             = "002"
	postgresMigrationHotEvents                   = "003"
	postgresMigrationAdminAuditOutbox            = "004"
	postgresMigrationAdminAuth                   = "005"
	postgresMigrationDomainEventOutbox           = "006"
	postgresMigrationDomainEventStream           = "007"
	postgresMigrationColdArchiveHealthEvents     = "054"
	postgresMigrationUsageMeter                  = "008"
	postgresMigrationNonHumanIdentity            = "009"
	postgresMigrationHotEventsText               = "010"
	postgresMigrationHotEventsRegion             = "050"
	postgresMigrationWorkloadNonce               = "011"
	postgresMigrationHumanIdentity               = "012"
	postgresMigrationHumanIdentityImportRun      = "013"
	postgresMigrationHumanIdentitySource         = "014"
	postgresMigrationHumanIdentitySourceState    = "015"
	postgresMigrationHumanIdentitySourcePolicy   = "016"
	postgresMigrationConnectorRegistry           = "017"
	postgresMigrationConnectorRegistryGeneration = "060"
	postgresMigrationDeviceInventory             = "018"
	postgresMigrationDevicePostureTrust          = "058"
	postgresMigrationAgentTelemetry              = "019"
	postgresMigrationAgentPostureTrust           = "059"
	postgresMigrationLocalCredentials            = "020"
	postgresMigrationCredentialTOTP              = "048"
	postgresMigrationCredentialRevision          = "049"
	postgresMigrationCredentialWriterProtocol    = "051"
	postgresMigrationCredentialLastLogin         = "073"
	postgresMigrationSteerExclusions             = "021"
	postgresMigrationConfigVersions              = "022"
	postgresMigrationAdminTenantModel            = "023"
	postgresMigrationAdminTenantModelOperator    = "024"
	postgresMigrationAdminSites                  = "025"
	postgresMigrationAdminSiteDoorOrder          = "061"
	postgresMigrationApplicationCatalog          = "026"
	postgresMigrationApplicationCatalogImport    = "057"
	postgresMigrationObservedExclusions          = "027"
	postgresMigrationCPStateBlobs                = "028"
	postgresMigrationGrantBlobRevision           = "056"
	postgresMigrationStateBlobRevision           = "062"
	postgresMigrationStateRows                   = "063"
	postgresMigrationAuthFlowResults             = "053"
	postgresMigrationManualHotLogDelete          = "055"
	postgresMigrationEnrolmentTokens             = "029"
	postgresMigrationEnrolmentTokenIssuerLabel   = "030"
	postgresMigrationEnrolmentTokenGroupID       = "074"
	postgresMigrationObservedTrustTelemetry      = "031"
	postgresMigrationObservedAgentPolicyKeys     = "032"
	// 042 adds the recovery name a device says it holds, and what it deliberately did not apply. Listed here
	// because a component applies ONLY its own migrations: a migration file this list does not name is a file
	// that never runs, and the column then exists in the in-memory store and nowhere else.
	postgresMigrationObservedRecoveryName   = "042"
	postgresMigrationObservedRecoveryTarget = "043"
	// ★★★ 045 — the interception refusal journal and the SNI a device actually presents. Adding the columns
	// without adding this line creates neither: every write is dropped with "column does not exist", which on
	// 2026-08-22 took the observed store to "no devices reported" across three posture checks within a minute
	// of deploying. The list is explicit on purpose; the cost of that is that it has to be extended.
	postgresMigrationObservedInterceptionRefusals = "045"
	postgresMigrationInternalCAs                  = "046"
	// ★ A MIGRATION FILE THAT NOTHING SELECTS IS NOT A MIGRATION (2026-08-12, ninth review). 033 was written
	// and never listed here, while the INSERT it exists for already named the composite conflict target — so
	// against a real PostgreSQL every update outcome failed with "no unique constraint matching", answered 500,
	// and the whole reporting lane was dead in exactly the deployment it was built for.
	postgresMigrationAgentUpdateEventScope = "033"
	// 034 adds `refused` to the status CHECK: a device told to update that cannot is a fleet state, and every
	// one of those rows was being rejected.
	postgresMigrationAgentUpdateRefused = "034"
	// 035 makes "this identity has already enrolled" a row rather than a field in a blob, so every issuer
	// takes the SAME decision instead of each answering from the state it loaded.
	postgresMigrationEnrolledIdentityClaims = "035"
	// 036 records that the EXISTING fleet has been imported into the claim — the migration's end, so a node
	// with nothing to contribute cannot mistake its own empty backfill for the deployment being ready.
	postgresMigrationEnrolledIdentityClaimBarrier = "036"
	// 037 moves claim rows written before the tenant key was canonicalised. Without it the canonicalisation
	// re-opens the double-claim hole for every identity claimed before the upgrade.
	postgresMigrationEnrolledIdentityClaimTenantCase = "037"
	// 068 has a claim name the incarnation of the organization it was taken in, and keeps, for each incarnation,
	// whether an erasure has closed it (organization_incarnation.go).
	postgresMigrationEnrolledIdentityClaimIncarnations = "068"
	// 038 records DELETED tenants. The bundle's tenant section UPSERTs — deliberately, since an absent entry is
	// indistinguishable from a truncated payload — so a deletion has to be named to travel at all. Without the
	// table the control plane deletes a tenant and every Edge keeps serving it.
	postgresMigrationAdminTenantModelDeletions = "038"
	// 067 gives each organization an incarnation, kept with the record of its deletion (organization_incarnation.go).
	postgresMigrationAdminTenantModelIncarnation = "067"
	// 072 keeps the name a deleted organization had, until the erasure of that lifetime is ordered.
	postgresMigrationAdminTenantModelDeletionName = "072"
	// 039 carries the STANDING DELEGATION. Without it the Postgres backend answers false for every
	// organization, whatever they granted — the operator envelope is inert in the backend the deployment
	// documentation names for production, and the customer's own screen reads "not allowed" one second after
	// they allowed it. The file store held it from the start, so the two backends disagreed about the one
	// field that decides whether the operator may act inside a customer at all.
	postgresMigrationAdminTenantModelDelegation = "039"
	// 040 carries the REST of the envelope, found by comparing the model's fields to the store's columns rather
	// than by noticing another one. operator_elevation_requires_approval fails OPEN when dropped — the
	// organization's requirement that it approve first simply does not apply — and operator_elevations is the
	// customer's only record that the operator ever used the envelope at all.
	postgresMigrationAdminTenantModelEnvelope = "040"
	// 069 has an erasure order name the lifetime of the organization it erases, one order for each lifetime.
	postgresMigrationAdminTenantModelPurgeOrderIncarnation = "069"
	// 041 records ERASURE ORDERS. Found the same way 039 and 040 were — by comparing what the file store does
	// to what the Postgres store implements, rather than by waiting for a symptom. The Postgres backend had no
	// OrderPurge and no PurgeOrders at all, and both call sites reach them through a type assertion, so on a
	// Postgres control plane an ordered erasure recorded nothing, erased this node's own copy, and answered
	// with a result. Nodes that were offline, or that simply are not this one, were never told.
	postgresMigrationAdminTenantModelPurgeOrders = "041"
	// 044 carries WHO withdrew the delegation. The operator decided that an MSSP operator may not reopen what
	// the customer closed, and that rule rests on exactly one bit; dropped, it reads false and the rule fails
	// OPEN. Same class as 039 and 040 — a field the model has and the production backend does not, which is
	// how the envelope came to be inert on Postgres while every test on the file store passed.
	postgresMigrationAdminTenantModelDelegationWithdrawal = "044"
)

// postgresMigrationDeploymentRestores records a restore from a backup; see after_a_restore.go.
const postgresMigrationDeploymentRestores = "070"

// postgresMigrationDeploymentBackup records when the deployment was last backed up; see last_backup.go.
const postgresMigrationDeploymentBackup = "075"

// postgresMigrationObservedExtensionStops is the count of a macOS extension's unexpected stops a device
// reports; see observedExclusionEntry.ExtensionUnexpectedStops.
const postgresMigrationObservedExtensionStops = "071"

// The shared -postgres-dsn connection carries both the CP-state blob table and the enrolment-token ROWS. They
// travel together because they are selected by the same flag and opened on the same handle: an operator who set
// -enrolment-token-store=postgres and found the table missing would have no separate knob to turn.
func postgresCPStateBlobsMigrationVersions() []string {
	return []string{postgresMigrationCPStateBlobs, postgresMigrationEnrolmentTokens, postgresMigrationEnrolmentTokenIssuerLabel, postgresMigrationEnrolmentTokenGroupID, "047", postgresMigrationAuthFlowResults, postgresMigrationManualHotLogDelete, postgresMigrationGrantBlobRevision, postgresMigrationStateBlobRevision, postgresMigrationStateRows, postgresMigrationDeploymentRestores, postgresMigrationDeploymentBackup}
}

func selectPostgresComponentMigrations(migrations []migrationstore.Migration, component string, versions ...string) ([]migrationstore.Migration, error) {
	selected, err := migrationstore.SelectVersions(migrations, versions...)
	if err != nil {
		return nil, fmt.Errorf("select %s migrations: %w", component, err)
	}
	return selected, nil
}

func postgresExportWorkerMigrationVersions(hotStoreMode string) []string {
	versions := []string{
		postgresMigrationExportWorkerQueue,
		postgresMigrationAdminExportJobs,
		postgresMigrationAdminAuditOutbox,
	}
	if strings.EqualFold(strings.TrimSpace(hotStoreMode), "postgres") {
		versions = append(versions, postgresHotStoreMigrationVersions()...)
	}
	return versions
}

func postgresHotStoreMigrationVersions() []string {
	return []string{
		postgresMigrationHotEvents,
		postgresMigrationHotEventsText,
		postgresMigrationHotEventsRegion,
		"052",
	}
}

func postgresDomainEventOutboxMigrationVersions() []string {
	return []string{
		postgresMigrationDomainEventOutbox,
		postgresMigrationDomainEventStream,
		postgresMigrationColdArchiveHealthEvents,
	}
}

func postgresUsageMeterMigrationVersions() []string {
	return []string{
		postgresMigrationUsageMeter,
	}
}

func postgresNonHumanIdentityMigrationVersions() []string {
	return []string{
		postgresMigrationNonHumanIdentity,
	}
}

func postgresWorkloadAttestationNonceMigrationVersions() []string {
	return []string{
		postgresMigrationWorkloadNonce,
	}
}

func postgresHumanIdentityDirectoryMigrationVersions() []string {
	return []string{
		postgresMigrationHumanIdentity,
		postgresMigrationHumanIdentityImportRun,
		postgresMigrationHumanIdentitySource,
		postgresMigrationHumanIdentitySourceState,
		postgresMigrationHumanIdentitySourcePolicy,
	}
}

func postgresConnectorRegistryMigrationVersions() []string {
	return []string{
		postgresMigrationConnectorRegistry,
		postgresMigrationConnectorRegistryGeneration,
	}
}

func postgresDeviceInventoryMigrationVersions() []string {
	return []string{
		postgresMigrationDeviceInventory,
		postgresMigrationDevicePostureTrust,
	}
}

// postgresEnrolledIdentityClaimMigrationVersions is the one-time identity claim an ISSUING Edge needs.
func postgresEnrolledIdentityClaimMigrationVersions() []string {
	return []string{
		postgresMigrationEnrolledIdentityClaims,
		postgresMigrationEnrolledIdentityClaimBarrier,
		postgresMigrationEnrolledIdentityClaimTenantCase,
		// Applied where the claims are, whichever database that is: a database of claims alone is given it too.
		postgresMigrationEnrolledIdentityClaimIncarnations,
	}
}

func postgresAgentTelemetryMigrationVersions() []string {
	return []string{
		postgresMigrationAgentTelemetry,
		// 033 re-keys agent_update_events and agent_status_events to (tenant, device, event). It belongs to the
		// same store, so it is applied wherever the telemetry tables are.
		postgresMigrationAgentUpdateEventScope,
		postgresMigrationAgentUpdateRefused,
		postgresMigrationAgentPostureTrust,
	}
}

func postgresAdminSiteMigrationVersions() []string {
	return []string{
		postgresMigrationAdminSites,
		postgresMigrationAdminSiteDoorOrder,
	}
}

func postgresApplicationCatalogMigrationVersions() []string {
	return []string{
		postgresMigrationApplicationCatalog,
		postgresMigrationApplicationCatalogImport,
	}
}

func postgresObservedExclusionMigrationVersions() []string {
	return []string{
		postgresMigrationObservedExclusions,
		postgresMigrationObservedTrustTelemetry,
		postgresMigrationObservedAgentPolicyKeys,
		postgresMigrationObservedRecoveryName,
		postgresMigrationObservedRecoveryTarget,
		postgresMigrationObservedInterceptionRefusals,
		postgresMigrationObservedExtensionStops,
	}
}
