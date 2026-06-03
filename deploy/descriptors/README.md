# Descriptors

Place your Protobuf **descriptor set** here as `service.pb`. It is mounted into
the authz-service (`DESCRIPTOR_FILE=/app/descriptors/service.pb`) and served to
the WASM filter, which decodes gRPC messages against it.

Generate it from your `.proto` files:

```bash
protoc \
  --descriptor_set_out=service.pb \
  --include_imports \
  your_service.proto
```

Then copy/move `service.pb` into this folder:

```bash
cp service.pb deploy/descriptors/service.pb
```

> Descriptor files (`*.pb`) are **gitignored** — they are generated, can be
> large, and may be specific to your environment. Do not commit them.
