# Selected ordinary team fields

This root profile selects typed ordinary metadata on the existing team create,
update and exact-team read owners. It is not native storage, original-key
execution, HTTP selection, another permission owner or a new team operation.
Native composition must explicitly implement the selected command/read profile;
legacy fixed-field adapters must reject it rather than silently drop values.

## Shape and composition

```go
fields, err := organization.NewTeamFieldsService(existingTeamService, declaration)
if err != nil {
    return err
}
command, err := fields.PrepareUpdate(ctx, organization.TeamFieldsUpdateRequest{
    UpdateTeamRequest: exactExistingUpdate,
    SchemaVersion: declaration.Schema.Version,
    Fields: replacements,
})
```

The base service must already select teams and `LifecycleVersion: 1`. Its same
repository must implement `TeamFieldsReader`, returning one current primary
organization, manager, team, stored schema and value snapshot. Missing selected
support fails closed; raw fallback would lose intent. `TeamFieldsConfig` reuses
the published ordinary organization-field declaration and fingerprint semantics:
at most 16 string/bool/int64 fields, 64-byte names, 4096-byte strings, reserved
name/slug/active exclusions and no lists, time, secret/indexed or self-write
fields. The shared conservative default-schema budget remains unchanged.
Schema version owns normalization, validation and redaction callback semantics.

Organization/team snapshots remain comparable and unchanged. Selected metadata
has a separate `TeamFieldsView`; absence means a zero stored profile and no
values, not schema defaults. A nonzero mismatched stored profile conflicts and
requires an explicit owner migration rather than silent reinterpretation.

## Existing authority and exact versions

Team actions retain the existing organization-scoped permission owner and exact
create/update/get actions. Authenticated tenant/actor, current owner or manager,
parent organization and exact team are never selected by metadata. The processor
receives the original organization resource with immutable
`organization.policy-version`, `organization.team-id` and
`organization.team-version` attributes. This does not invent an
`organization.team` permission resource or a self-write shortcut.

Create first performs existing team admission, then prepares declared defaults
and values. Update retains exact organization/team versions and the required
name. It can keep that name only when normalized supplied metadata actually
changes; a raw same-name or true selected no-op still conflicts. Omitted update
values survive, defaults are create-only and the merged value budget is checked.
Native execution must repeat merge, actual-change and generation checks under
its original organization/team Work locks and preserve audit/version effects.

Get preserves the existing manager-only exact-team read admission before the
schema-specific output policy. Declared output permission and current redaction
omit values without reconstruction or defaults. Current session and the complete
parent/actor/team/schema/value snapshot are rechecked before returning; a changed
generation, revoked actor or denied policy returns no partial projection.

## Command and original-key boundary

Selected create/update use the distinct `organization-team-fields` command
schema. `TeamFieldsInput.FeatureFields` emits exact `team.fields.*` named scalar
headers, ordered field names and scalar values, not an arbitrary JSON wrapper.
The complete field header/name/kind/value envelope is at most 8192 bytes; the
native owner must additionally validate its complete 128-field command envelope.
An absent team-field profile emits nothing, preserving existing native bytes.
Organization-field headers and raw team descriptors are unchanged.

`TeamFieldsCreateOperationRequest` and `TeamFieldsUpdateOperationRequest` retain
the original key and exact existing request syntax, adding schema version and
bounded replacements. Their validation is not authorization or command
admission. Native original-key support is a separate required public consumer;
matching retries must recover only the exact original schema, fingerprint and
typed intent under current native authority. Unknown outcomes never authorize a
fresh command, renewed observation or post-mutation metadata read.

No deletion admission, cascade engine, new session profile or sibling resource's
additional fields are selected here.
