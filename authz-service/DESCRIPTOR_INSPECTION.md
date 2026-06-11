# Descriptor Validation & Inspection

The authz-service validates the protocol buffer descriptor (`.pb`) at startup
and exposes a JSON introspection endpoint to query its contents — services,
methods, HTTP annotations, and message field schemas — without any offline
tooling (`grpcurl`, `protoc`, `buf`).

Related: [wasm-plugin/DESCRIPTOR_VALIDATION.md](../wasm-plugin/DESCRIPTOR_VALIDATION.md)
documents the WASM plugin's *runtime* checks that these startup checks mirror.

---

## Startup Validation

Three checks run when the descriptor loads (`Store.LoadFromFile` →
`BuildInfo`), in order:

### 1. Is it a valid `FileDescriptorSet`? — hard fail

The raw bytes must unmarshal as a `google.protobuf.FileDescriptorSet` (the
output of `protoc --descriptor_set_out`). Catches corrupt, truncated, or
wrong-format files.

```text
fatal: descriptor /app/descriptors/uos.pb failed validation:
       not a valid FileDescriptorSet: proto: cannot parse invalid wire-format data
```

A set that parses but contains zero files is also rejected.

### 2. Is it complete and internally consistent? — hard fail

The set is fully resolved: every `import` must be present in the set, and
every type reference (method input/output, field types, extensions) must
resolve. This catches the most common real-world mistake — a descriptor built
**without `--include_imports`**, where `google/api/annotations.proto` is not
embedded:

```text
fatal: descriptor ... failed validation:
       incomplete descriptor set (built without --include_imports?): ...
```

Always generate descriptors with:

```bash
protoc --include_imports --descriptor_set_out=descriptor.pb *.proto
```

**If check 1 or 2 fails, the service exits (code 1).** A bad descriptor never
reaches Envoy: the deploy rollout stalls instead of the WASM plugin denying
live traffic in fail-closed mode.

### 3. Does every method have a `google.api.http` annotation? — warning only

Each method is checked for the annotation with both an HTTP verb and a path
(an empty pattern counts as missing). This mirrors the WASM plugin's
fail-closed contract: a method without it is denied UNIMPLEMENTED at runtime.

```text
warn: Method bio.BioService/FingerQss has no google.api.http annotation -
      the WASM plugin will DENY it in fail-closed mode
```

Non-fatal by design: it only matters for methods actually routed through the
plugin in fail-closed mode (backend-only services often legitimately lack
annotations). The same findings are queryable via `validation` in the JSON
endpoint (below).

On success, the startup log prints the inventory:

```text
info: Loaded descriptor 'uos.pb' from /app/descriptors/uos.pb (209437 bytes)
info:   service uos.UniversalOrchestrationService (46 methods)
info:   ...
info: Descriptor 'uos.pb' validated: 17 file(s), 12 service(s), 93 method(s)
```

### What is NOT validated

Whether the descriptor matches what **clients actually send**. A descriptor
can pass all three checks and still be a different revision than the client's
proto — surfacing at runtime as a plugin decode failure, e.g.
`invalid wire type: Varint (expected LengthDelimited)`. That requires
comparing the descriptor against the client's proto source; no static check
on the file alone can catch it.

---

## JSON Inspection Endpoint

```text
GET /descriptors/{name}?format=json
```

Serving raw binary (`GET /descriptors/{name}`) and base64
(`?format=base64`, used by the WASM plugin) is unchanged — the plugin always
receives bytes identical to the file on disk.

### Query parameters

| Parameter | Effect |
| --------- | ------ |
| `format=json` | Required for the parsed view |
| `service=<full name>` | Only that service, e.g. `service=uos.UniversalOrchestrationService` (404 if unknown) |
| `method=<name>` | Only that method, e.g. `method=UpdateDemoCall` (requires `service=`; 404 if unknown) |
| `include=messages` | Adds field schemas of the selected methods' input/output messages, plus every message/enum type reachable from their fields (transitive, recursion-safe) |

Errors: unknown descriptor/service/method → `404`; `method=` without
`service=` → `400`.

### Response shape

```json
{
  "name": "uos.pb",
  "files": ["google/api/annotations.proto", "...", "uos.proto"],
  "services": [
    {
      "name": "uos.UniversalOrchestrationService",
      "methods": [
        {
          "name": "UpdateDemoCall",
          "input": "ucdemographicservice.UpdateDemoRequest",
          "output": "ucdemographicservice.UpdateDemoResponse",
          "client_streaming": false,
          "server_streaming": false,
          "http": { "method": "POST", "path": "/v1/uos/demo", "body": "*" }
        }
      ]
    }
  ],
  "validation": {
    "valid": false,
    "methods_missing_http_annotation": ["uos.UniversalOrchestrationService/LogCollectorService"]
  },
  "messages": {
    "ucdemographicservice.UpdateDemoRequest": {
      "name": "ucdemographicservice.UpdateDemoRequest",
      "fields": [
        { "name": "sid", "number": 1, "type": "string" },
        { "name": "dobType", "number": 6, "type": "enum", "type_name": "ucdemographicservice.DobType" },
        { "name": "address", "number": 8, "type": "message", "type_name": "ucdemographicservice.Address" },
        { "name": "relations", "number": 12, "type": "message", "type_name": "ucdemographicservice.Relation", "repeated": true }
      ]
    }
  },
  "enums": {
    "ucdemographicservice.DobType": {
      "name": "ucdemographicservice.DobType",
      "values": [
        { "name": "APPROXIMATE", "number": 0 },
        { "name": "DECLARED", "number": 1 },
        { "name": "VERIFIED", "number": 2 }
      ]
    }
  }
}
```

Notes:

- `http` is `null` for a method missing its annotation, and the method is
  listed in `validation.methods_missing_http_annotation`.
- `validation` always reflects the **whole descriptor**, even when the
  response is filtered with `service=`/`method=`.
- `messages`/`enums` appear only with `include=messages`. Field entries carry
  `repeated`, `optional` (proto3 explicit optional), `oneof` (containing oneof
  name), and map fields render as `"type": "map<string, string>"`.

---

## Querying — Cookbook

In the local harness the authz port (8080) is not published to the host, so
run curl inside the docker network:

```bash
alias dcurl='docker run --rm --network dockernet curlimages/curl -s'
```

(Or add a port mapping like `"8081:8080"` to docker-compose.yaml and use
plain `curl localhost:8081/...`.)

```bash
# Which descriptors are loaded?
dcurl http://authz-service:8080/descriptors

# 1. Everything: services → methods → annotations + validation verdict
dcurl "http://authz-service:8080/descriptors/uos.pb?format=json"

# 2. One service (fully qualified name)
dcurl "http://authz-service:8080/descriptors/uos.pb?format=json&service=uos.UniversalOrchestrationService"

# 3. One method
dcurl "http://authz-service:8080/descriptors/uos.pb?format=json&service=uos.UniversalOrchestrationService&method=UpdateDemoCall"

# 4. With message field schemas
dcurl "http://authz-service:8080/descriptors/uos.pb?format=json&service=uos.UniversalOrchestrationService&method=UpdateDemoCall&include=messages"
```

### jq recipes

```bash
# List all services
... | jq -r '.services[].name'

# List methods of the (filtered) service
... | jq -r '.services[0].methods[].name'

# Method → HTTP route mapping (what the WASM plugin reconstructs)
... | jq -r '.services[0].methods[] | "\(.name) → \(.http.method // "NONE") \(.http.path // "-")"'

# Which methods would be denied in fail-closed mode?
... | jq -r '.validation.methods_missing_http_annotation[]'

# Field list of a request message
... | jq '.messages["ucdemographicservice.UpdateDemoRequest"].fields'

# CI gate: exit non-zero unless every method has its HTTP annotation
... | jq -e '.validation.valid'
```

### CI example

```bash
#!/usr/bin/env bash
# Fail the pipeline if the descriptor is incomplete for fail-closed mode.
set -euo pipefail
curl -sf "http://authz-service:8080/descriptors/uos.pb?format=json" \
  | jq -e '.validation.valid' >/dev/null \
  || { echo "descriptor has methods missing google.api.http annotations"; exit 1; }
```

---

## Offline Alternatives

Before the endpoint existed (or without a running authz-service), the same
questions are answerable from a terminal:

```bash
# Validate + list services / methods / details
grpcurl -protoset uos.pb list
grpcurl -protoset uos.pb list uos.UniversalOrchestrationService
grpcurl -protoset uos.pb describe uos.UniversalOrchestrationService.UpdateDemoCall

# Strict structural validation (CI-friendly; catches missing --include_imports)
buf build uos.pb -o /dev/null
```
