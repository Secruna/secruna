# Wire contract fixtures

`consume-wire.schema.json` and `cancel-wire.schema.json` are generated from the
OpenAPI components `DeviceApprovalConsume` and `DeviceApprovalCancel`. To refresh
these snapshots, run from the repository root:

```sh
tools/go run internal/controlclient/testdata/export-contracts.go "$OPENAPI_DOCUMENT"
```

The exporter preserves schema constraints and named fields, excluding prose
descriptions. The input document is supplied explicitly; the repository does not
need access to it when running tests.

`approval-wire.schema.json` remains a manual transcription of the approval request
key sets. The create component's nested objects do not yet define their properties,
so it cannot supply a complete nested key-set contract. Optional full context and
diff fields are included so tests can populate every field.

Event, batch and device-state tests read the published schemas directly. Event
uploads exclude `local` and the export-only `device_id` and `user_id` members.
