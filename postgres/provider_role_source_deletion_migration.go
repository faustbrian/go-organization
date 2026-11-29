package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// ProviderRoleSourceDeletionMigrationSource optionally extends
// ProviderRoleSourceProjectionMigrationSource with durable deletion provenance.
// Install before the provider owner selects project_provider_role_source_deletion
// instead of its ordinary projector for deletion admission. That one transition
// retires the source at its exact successor generation with unchanged mapping
// and advances active organization policy once, including when no grants or
// source row existed. The provider owner must
// not also advance organization policy for that deletion.
//
// Version adds a nullable, unbackfilled column and NOT VALID constraint under a
// short lock budget. Commit that migration before installing ValidationVersion;
// do not combine both steps in one native migration command batch. Older writers
// retain the ordinary projector signature but cannot reactivate a deletion-marked
// source or erase its provenance. Both migrations are forward-only: rolling back
// application code must retain the column, guard and deletion tombstones.
type ProviderRoleSourceDeletionMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns expansion and later validation without contacting storage. Both
// versions must be distinct, increasing, nonzero signed-64-bit migration IDs.
func (s ProviderRoleSourceDeletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= s.ValidationVersion || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "organization_provider_role_source_deletion", migrations.TransactionModeDefault, providerRoleSourceDeletionSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "organization_provider_role_source_deletion_validation", migrations.TransactionModeDefault, providerRoleSourceDeletionValidationSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

const providerRoleSourceDeletionValidationSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE organization.provider_role_sources
VALIDATE CONSTRAINT organization_provider_role_source_deletion_shape;`

// LIFECYCLE_CASCADES.md lifecycle.cascade.enterprise_provider_delete assigns the
// organization epoch to this owner. Captured OLD/NEW transition semantics remain
// grant-sensitive for ordinary projection; deletion is a distinct first-entry
// transition, not an additional bump layered over ordinary retirement.
const providerRoleSourceDeletionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE organization.provider_role_sources
 ADD COLUMN deletion_cascade_id bytea,
 ADD CONSTRAINT organization_provider_role_source_deletion_shape CHECK (
   deletion_cascade_id IS NULL OR (
     octet_length(deletion_cascade_id)=16
     AND deletion_cascade_id<>decode(repeat('00',16),'hex')
     AND NOT active
   )
 ) NOT VALID;
CREATE FUNCTION organization.guard_provider_role_source_deletion() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
  IF OLD.deletion_cascade_id IS NOT NULL THEN
    IF TG_OP='DELETE' THEN
      RAISE EXCEPTION 'provider role source deletion tombstone is retained' USING ERRCODE='23514';
    END IF;
    IF NEW.deletion_cascade_id IS DISTINCT FROM OLD.deletion_cascade_id
      OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
      OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
      OR NEW.provider_id IS DISTINCT FROM OLD.provider_id
      OR NEW.generation IS DISTINCT FROM OLD.generation
      OR NEW.mapping_version IS DISTINCT FROM OLD.mapping_version
      OR NEW.active THEN
      RAISE EXCEPTION 'provider role source deletion checkpoint is immutable' USING ERRCODE='23514';
    END IF;
  END IF;
  IF TG_OP='DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$guard$;
CREATE TRIGGER organization_provider_role_source_deletion_guard
BEFORE UPDATE OR DELETE ON organization.provider_role_sources
FOR EACH ROW EXECUTE FUNCTION organization.guard_provider_role_source_deletion();
CREATE OR REPLACE FUNCTION organization.invalidate_provider_role_source_policy() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $policy$
DECLARE
  policy_version numeric;
  policy_tenant text;
  policy_organization text;
BEGIN
  policy_tenant:=NEW.tenant_id;
  policy_organization:=NEW.organization_id;
  IF NEW.deletion_cascade_id IS NOT NULL THEN
    IF TG_OP='UPDATE' THEN
      IF OLD.deletion_cascade_id IS NOT NULL THEN
        RETURN NULL;
      END IF;
    END IF;
  ELSE
    IF TG_OP='INSERT' THEN
      RETURN NULL;
    END IF;
    IF NOT OLD.active OR NOT (
      NEW.generation IS DISTINCT FROM OLD.generation
      OR NEW.mapping_version IS DISTINCT FROM OLD.mapping_version OR NOT NEW.active
    ) THEN
      RETURN NULL;
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM organization.provider_role_grants
      WHERE tenant_id=OLD.tenant_id AND organization_id=OLD.organization_id AND provider_id=OLD.provider_id
        AND provider_generation=OLD.generation AND mapping_version=OLD.mapping_version AND cardinality(role_ids)>0
    ) THEN
      RETURN NULL;
    END IF;
    policy_tenant:=OLD.tenant_id;
    policy_organization:=OLD.organization_id;
  END IF;
  -- Retain the provider owner's authority fence and fail rather than waiting
  -- behind an organization writer with the opposite lock order.
  SELECT version INTO policy_version FROM organization.organizations
  WHERE tenant_id=policy_tenant AND organization_id=policy_organization AND state='active'
  FOR NO KEY UPDATE NOWAIT;
  IF NOT FOUND THEN
    IF NEW.deletion_cascade_id IS NOT NULL THEN
      RAISE EXCEPTION 'provider deletion requires an active organization epoch' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
  END IF;
  IF policy_version=18446744073709551615 THEN
    RAISE EXCEPTION 'organization policy epoch exhausted' USING ERRCODE='22003';
  END IF;
  UPDATE organization.organizations SET version=version+1
  WHERE tenant_id=policy_tenant AND organization_id=policy_organization
    AND state='active' AND version=policy_version AND version<18446744073709551615;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'organization policy invalidation did not advance' USING ERRCODE='23514';
  END IF;
  RETURN NULL;
END;
$policy$;
DROP TRIGGER organization_provider_role_source_policy ON organization.provider_role_sources;
CREATE CONSTRAINT TRIGGER organization_provider_role_source_policy
AFTER UPDATE ON organization.provider_role_sources
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW WHEN (OLD.deletion_cascade_id IS NULL AND (
  NEW.deletion_cascade_id IS NOT NULL OR (OLD.active AND (
    NEW.generation IS DISTINCT FROM OLD.generation OR NEW.mapping_version IS DISTINCT FROM OLD.mapping_version OR NOT NEW.active
  ))
)) EXECUTE FUNCTION organization.invalidate_provider_role_source_policy();
CREATE CONSTRAINT TRIGGER organization_provider_role_source_deletion_policy_insert
AFTER INSERT ON organization.provider_role_sources
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW WHEN (NEW.deletion_cascade_id IS NOT NULL)
EXECUTE FUNCTION organization.invalidate_provider_role_source_policy();
CREATE FUNCTION organization.project_provider_role_source_deletion(
  tenant text, org text, provider text, source_generation numeric, source_mapping numeric, cascade_id bytea
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $project$
BEGIN
  IF cascade_id IS NULL OR octet_length(cascade_id)<>16 OR cascade_id=decode(repeat('00',16),'hex')
    OR source_generation IS NULL OR source_generation<1 OR source_generation>18446744073709551615
    OR source_generation<>trunc(source_generation)
    OR source_mapping IS NULL OR source_mapping<1 OR source_mapping>18446744073709551615
    OR source_mapping<>trunc(source_mapping) THEN
    RAISE EXCEPTION 'provider role source deletion input is invalid' USING ERRCODE='23514';
  END IF;
  INSERT INTO organization.provider_role_sources AS prior
  (tenant_id,organization_id,provider_id,generation,mapping_version,active,deletion_cascade_id)
  VALUES (tenant,org,provider,source_generation,source_mapping,false,cascade_id)
  ON CONFLICT (tenant_id,organization_id,provider_id) DO UPDATE SET
    generation=EXCLUDED.generation,active=false,deletion_cascade_id=EXCLUDED.deletion_cascade_id
  WHERE prior.generation<18446744073709551615 AND prior.generation+1=EXCLUDED.generation
    AND prior.mapping_version=EXCLUDED.mapping_version
    AND prior.deletion_cascade_id IS NULL;
  IF FOUND THEN
    RETURN;
  END IF;
  -- An exact retry reads the retained checkpoint without creating an UPDATE
  -- event, so it cannot enqueue another deferred policy bump.
  IF EXISTS (
    SELECT 1 FROM organization.provider_role_sources
    WHERE tenant_id=tenant AND organization_id=org AND provider_id=provider
      AND generation=source_generation AND mapping_version=source_mapping
      AND deletion_cascade_id=cascade_id AND NOT active
  ) THEN
    RETURN;
  END IF;
  RAISE EXCEPTION 'provider role source deletion checkpoint differs' USING ERRCODE='23514';
END;
$project$;`
