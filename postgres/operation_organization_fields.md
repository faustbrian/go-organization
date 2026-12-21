# Typed fields on original-key operations

Select `ContributorConfig.OrganizationFields` and install the existing
`OrganizationFieldsMigrationSource` alongside the existing request-key and
request-key-preparation migrations. `NewOperationService` borrows that source
service; it does not introduce another key, command, journal or result owner.

Use `OperationService.CreateFields` with
`organization.OrganizationFieldsCreateOperationRequest`, or `UpdateFields`
with `organization.OrganizationFieldsUpdateOperationRequest`. Each embeds its
legacy keyed request and adds `SchemaVersion` and typed `Fields` replacements.
Create fills configured defaults. Update preserves omitted fields and accepts
actual field-only changes at the original expected organization version.

The original request intent includes the selected schema fingerprint and exact
supplied field names, types and scalar values before normalization. Repeat the
same key and exact input after an uncertain result. Matching retries recover
the retained command and outcome under current disclosure authority; they do
not normalize, prepare, allocate another organization or execute again.
Changed field intent conflicts, including false versus omission. Changing
between legacy and typed operations under one original key also conflicts.

Mutation methods return the existing `organization.StoreResult`, not a fresh
field view. Select `GetOrganizationFields` separately for the current permitted,
redacted `organization.OrganizationFieldsView`. That read has current authority
and generation checks; it is not the historical mutation result.

Existing `Create`, `Update`, `Get` and legacy recovery framing stay unchanged.
Keep the original `OperationServiceConfig.ConfigurationID`, request namespace,
custody keys and request-key policy when adding this optional capability if
existing legacy keys must remain recoverable. Material policy changes retain
the existing configuration-change contract; enabling typed fields does not
authorize reinterpreting previously admitted keys or migrating stored fields.
