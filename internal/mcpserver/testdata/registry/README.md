# MCP Registry server.json schema

`server.schema.2025-12-11.json` is the published MCP Registry schema
`https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`, copied unchanged from
`internal/validators/schemas/2025-12-11.json` of `github.com/modelcontextprotocol/registry` v1.8.9
(licensed Apache-2.0, older contributions MIT). It is test data only and is not shipped.

`TestRegistryEntry` validates `integrations/mcp-registry/server.json` against it and pins its SHA-256, so an
edit of this file fails the test. Replace it only with a newer published version, together with the `$schema`
of the entry and the constants in `server_test.go`.
