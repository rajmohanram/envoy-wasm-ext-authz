# Descriptor Validation in Fail-Closed Mode

## Overview

When the WASM plugin is configured with `fail_open=false` (strict authorization mode), it enforces **strict descriptor validation** to ensure all gRPC methods are properly defined and documented in the protocol buffer descriptor.

## Validation Rules

The plugin validates the following requirements in fail-closed mode:

### 1. Service and Method Must Exist in Descriptor

**Requirement:** The gRPC service and method specified in the request path MUST be defined in the descriptor pool.

**Example Path:** `/logstream.LogService/StreamLogs`

**What's Checked:**
- Service `logstream.LogService` exists in descriptor
- Method `StreamLogs` exists in the service definition

**Error Response (if not found):**
```
HTTP Status: 501 Not Implemented
gRPC Status: 12 (UNIMPLEMENTED)
gRPC Message: "Not implemented: Service or method not found in descriptor"
```

**Log Output:**
```
[grpc_authz_filter] DENY: Service/method not found in descriptor: /logstream.LogService/StreamLogs (fail-closed mode)
```

---

### 2. HTTP Annotations Must Exist in Descriptor

**Requirement:** The gRPC method MUST have HTTP annotation (google.api.http option) defined in the protobuf file.

**Example Protobuf:**
```protobuf
import "google/api/annotations.proto";

service LogService {
  rpc StreamLogs(StreamRequest) returns (stream LogMessage) {
    option (google.api.http) = {
      post: "/v1/logs/stream"
      body: "*"
    };
  }
}
```

**What's Checked:**
- The method has `google.api.http` option defined
- HTTP method (GET, POST, etc.) is specified
- HTTP path is specified

**Error Response (if not found):**
```
HTTP Status: 501 Not Implemented
gRPC Status: 12 (UNIMPLEMENTED)
gRPC Message: "Not implemented: HTTP annotation missing in descriptor"
```

**Log Output:**
```
[grpc_authz_filter] DENY: HTTP annotation missing in descriptor for LogService/StreamLogs (fail-closed mode)
```

---

## Behavior by Mode

| Condition | fail_open=true (Pass-through) | fail_open=false (Strict) |
|-----------|-------------------------------|--------------------------|
| **Service/method not in descriptor** | ✅ Allow (log debug warning) | ❌ DENY (gRPC status 12) |
| **HTTP annotation missing** | ✅ Allow (log debug warning) | ❌ DENY (gRPC status 12) |
| **Descriptor load failed** | ✅ Allow (no descriptor needed) | ❌ DENY (gRPC status 14) |
| **Authorization service down** | N/A (authz disabled) | ❌ DENY (gRPC status 14) |

---

## Configuration

### Fail-Open Mode (Pass-through)
```json
{
  "fail_open": true,
  "authz_enabled": false,
  "log_level": "info"
}
```

**Behavior:**
- No descriptor validation
- No authorization
- Requests pass through directly

---

### Fail-Closed Mode (Strict)
```json
{
  "fail_open": false,
  "authz_enabled": true,
  "authz_service_url": "authz-service:8090",
  "descriptor_url": "authz-service:8090/descriptors/logstream_descriptor.pb?format=base64",
  "log_level": "info"
}
```

**Behavior:**
- Descriptor MUST load successfully
- Service/method MUST exist in descriptor
- HTTP annotations MUST exist in descriptor
- All requests MUST be authorized

---

## Testing Scenarios

### Test 1: Service Not in Descriptor

**Setup:**
1. Configure `fail_open=false`
2. Load a descriptor that doesn't include the target service

**Request:**
```bash
grpcurl -plaintext localhost:8080 unknown.service/Method
```

**Expected Result:**
```
ERROR:
  Code: Unimplemented
  Message: Not implemented: Service or method not found in descriptor
```

---

### Test 2: Method Not in Service

**Setup:**
1. Configure `fail_open=false`
2. Call a method that doesn't exist in the service

**Request:**
```bash
grpcurl -plaintext localhost:8080 logstream.LogService/NonExistentMethod
```

**Expected Result:**
```
ERROR:
  Code: Unimplemented
  Message: Not implemented: Service or method not found in descriptor
```

---

### Test 3: HTTP Annotation Missing

**Setup:**
1. Configure `fail_open=false`
2. Define a service method WITHOUT `google.api.http` option

**Protobuf (Missing Annotation):**
```protobuf
service LogService {
  rpc StreamLogs(StreamRequest) returns (stream LogMessage);
  // Missing: option (google.api.http) = { ... };
}
```

**Expected Result:**
```
ERROR:
  Code: Unimplemented
  Message: Not implemented: HTTP annotation missing in descriptor
```

---

## Error Code Reference

| Error Condition | HTTP Status | gRPC Status | gRPC Code | Description |
|-----------------|-------------|-------------|-----------|-------------|
| Descriptor load failed | 503 | UNAVAILABLE | 14 | Service unavailable: descriptor load failed |
| Service/method not found | 501 | UNIMPLEMENTED | 12 | Service or method not found in descriptor |
| HTTP annotation missing | 501 | UNIMPLEMENTED | 12 | HTTP annotation missing in descriptor |
| Authorization denied | 403 | PERMISSION_DENIED | 7 | Forbidden |
| Authz service unavailable | 503 | UNAVAILABLE | 14 | Service unavailable: authz service unreachable |

---

## Best Practices

### 1. Always Include HTTP Annotations
```protobuf
import "google/api/annotations.proto";

service MyService {
  rpc MyMethod(Request) returns (Response) {
    option (google.api.http) = {
      post: "/v1/my/method"
      body: "*"
    };
  }
}
```

### 2. Test Descriptor Coverage

Before deploying to production with `fail_open=false`:
1. Generate descriptor: `protoc --include_imports --descriptor_set_out=descriptor.pb *.proto`
2. Verify all services/methods are included
3. Verify all methods have HTTP annotations
4. Test with `fail_open=false` in staging environment

The authz-service validates the descriptor at startup (it refuses to start on
an unresolvable descriptor set) and exposes the parsed view for inspection:

```bash
# Services, methods, HTTP annotations, and validation status
curl "http://authz-service:8090/descriptors/logstream_descriptor.pb?format=json"

# Fail CI if any method is missing its HTTP annotation
curl -s "http://authz-service:8090/descriptors/logstream_descriptor.pb?format=json" \
  | jq -e '.validation.valid'
```

See [authz-service/DESCRIPTOR_INSPECTION.md](../authz-service/DESCRIPTOR_INSPECTION.md)
for the full query syntax (`service=`, `method=`, `include=messages`), jq
recipes, and CI examples.

### 3. Monitor Logs

Watch for validation errors in Envoy logs:
```bash
docker logs -f envoy-frontend | grep "DENY:"
```

---

## Migration from fail_open=true to fail_open=false

1. **Start with fail_open=true** (no validation)
2. **Add HTTP annotations** to all gRPC methods
3. **Test thoroughly** with descriptor loaded
4. **Switch to fail_open=false** (enable validation)
5. **Monitor for UNIMPLEMENTED errors**
6. **Fix any missing definitions** in protobuf files

---

## Related Documentation

- [CONFIG_VALIDATION.md](CONFIG_VALIDATION.md) - Configuration validation rules
- [TEST_STRICT_MODE.md](TEST_STRICT_MODE.md) - Testing fail-closed mode
- [google/api/annotations.proto](https://github.com/googleapis/googleapis/blob/master/google/api/annotations.proto) - HTTP annotation reference
