package descriptors

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// appendFileWithImports adds fd and its transitive imports to the set, once
// each, in dependency order — mimicking `protoc --include_imports`.
func appendFileWithImports(fd protoreflect.FileDescriptor, seen map[string]bool, out *descriptorpb.FileDescriptorSet) {
	if seen[fd.Path()] {
		return
	}
	seen[fd.Path()] = true
	imports := fd.Imports()
	for i := 0; i < imports.Len(); i++ {
		appendFileWithImports(imports.Get(i).FileDescriptor, seen, out)
	}
	out.File = append(out.File, protodesc.ToFileDescriptorProto(fd))
}

func scalarField(name string, num int32, kind descriptorpb.FieldDescriptorProto_Type) *descriptorpb.FieldDescriptorProto {
	return &descriptorpb.FieldDescriptorProto{
		Name:   proto.String(name),
		Number: proto.Int32(num),
		Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
		Type:   kind.Enum(),
	}
}

func namedField(name string, num int32, kind descriptorpb.FieldDescriptorProto_Type, typeName string) *descriptorpb.FieldDescriptorProto {
	f := scalarField(name, num, kind)
	f.TypeName = proto.String(typeName)
	return f
}

// testFileProto builds the FileDescriptorProto equivalent of:
//
//	syntax = "proto3";
//	package logstream;
//	import "google/api/annotations.proto";
//
//	enum Level { DEBUG = 0; INFO = 1; }
//	message Options { bool follow = 1; }
//	message StreamRequest {
//	  string filter = 1;
//	  int32 limit = 2;
//	  Level level = 3;
//	  Options options = 4;
//	  map<string, string> labels = 5;
//	  repeated string tags = 6;
//	  oneof target { string app = 7; string host = 8; }
//	}
//	message LogMessage { string line = 1; Level level = 2; }
//	service LogService {
//	  rpc StreamLogs(StreamRequest) returns (stream LogMessage) {
//	    option (google.api.http) = { post: "/v1/logs/stream" body: "*" };
//	  }
//	  rpc NoAnno(StreamRequest) returns (LogMessage);
//	}
func testFileProto() *descriptorpb.FileDescriptorProto {
	streamOpts := &descriptorpb.MethodOptions{}
	proto.SetExtension(streamOpts, annotations.E_Http, &annotations.HttpRule{
		Pattern: &annotations.HttpRule_Post{Post: "/v1/logs/stream"},
		Body:    "*",
	})

	tags := scalarField("tags", 6, descriptorpb.FieldDescriptorProto_TYPE_STRING)
	tags.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()

	labels := namedField("labels", 5, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, ".logstream.StreamRequest.LabelsEntry")
	labels.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()

	app := scalarField("app", 7, descriptorpb.FieldDescriptorProto_TYPE_STRING)
	app.OneofIndex = proto.Int32(0)
	host := scalarField("host", 8, descriptorpb.FieldDescriptorProto_TYPE_STRING)
	host.OneofIndex = proto.Int32(0)

	return &descriptorpb.FileDescriptorProto{
		Name:       proto.String("logstream.proto"),
		Package:    proto.String("logstream"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"google/api/annotations.proto"},
		EnumType: []*descriptorpb.EnumDescriptorProto{{
			Name: proto.String("Level"),
			Value: []*descriptorpb.EnumValueDescriptorProto{
				{Name: proto.String("DEBUG"), Number: proto.Int32(0)},
				{Name: proto.String("INFO"), Number: proto.Int32(1)},
			},
		}},
		MessageType: []*descriptorpb.DescriptorProto{
			{
				Name:  proto.String("Options"),
				Field: []*descriptorpb.FieldDescriptorProto{scalarField("follow", 1, descriptorpb.FieldDescriptorProto_TYPE_BOOL)},
			},
			{
				Name: proto.String("StreamRequest"),
				Field: []*descriptorpb.FieldDescriptorProto{
					scalarField("filter", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
					scalarField("limit", 2, descriptorpb.FieldDescriptorProto_TYPE_INT32),
					namedField("level", 3, descriptorpb.FieldDescriptorProto_TYPE_ENUM, ".logstream.Level"),
					namedField("options", 4, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, ".logstream.Options"),
					labels,
					tags,
					app,
					host,
				},
				NestedType: []*descriptorpb.DescriptorProto{{
					Name: proto.String("LabelsEntry"),
					Field: []*descriptorpb.FieldDescriptorProto{
						scalarField("key", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
						scalarField("value", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING),
					},
					Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)},
				}},
				OneofDecl: []*descriptorpb.OneofDescriptorProto{{Name: proto.String("target")}},
			},
			{
				Name: proto.String("LogMessage"),
				Field: []*descriptorpb.FieldDescriptorProto{
					scalarField("line", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
					namedField("level", 2, descriptorpb.FieldDescriptorProto_TYPE_ENUM, ".logstream.Level"),
				},
			},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: proto.String("LogService"),
			Method: []*descriptorpb.MethodDescriptorProto{
				{
					Name:            proto.String("StreamLogs"),
					InputType:       proto.String(".logstream.StreamRequest"),
					OutputType:      proto.String(".logstream.LogMessage"),
					ServerStreaming: proto.Bool(true),
					Options:         streamOpts,
				},
				{
					Name:       proto.String("NoAnno"),
					InputType:  proto.String(".logstream.StreamRequest"),
					OutputType: proto.String(".logstream.LogMessage"),
				},
			},
		}},
	}
}

// testDescriptorSet marshals the test file plus its transitive imports — the
// equivalent of `protoc --include_imports --descriptor_set_out`.
func testDescriptorSet(t *testing.T) []byte {
	t.Helper()
	fdset := &descriptorpb.FileDescriptorSet{}
	appendFileWithImports(annotations.File_google_api_annotations_proto, map[string]bool{}, fdset)
	fdset.File = append(fdset.File, testFileProto())

	data, err := proto.Marshal(fdset)
	if err != nil {
		t.Fatalf("marshal test descriptor set: %v", err)
	}
	return data
}

func mustBuildInfo(t *testing.T) *Info {
	t.Helper()
	info, err := BuildInfo("test.pb", testDescriptorSet(t))
	if err != nil {
		t.Fatalf("BuildInfo: %v", err)
	}
	return info
}

func TestBuildInfoServicesAndMethods(t *testing.T) {
	info := mustBuildInfo(t)

	if len(info.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(info.Services))
	}
	svc := info.Services[0]
	if svc.Name != "logstream.LogService" {
		t.Errorf("service name = %q, want logstream.LogService", svc.Name)
	}
	if len(svc.Methods) != 2 {
		t.Fatalf("expected 2 methods, got %d", len(svc.Methods))
	}

	stream := svc.Methods[0]
	if stream.Name != "StreamLogs" {
		t.Errorf("method name = %q, want StreamLogs", stream.Name)
	}
	if stream.Input != "logstream.StreamRequest" || stream.Output != "logstream.LogMessage" {
		t.Errorf("method types = %s/%s, want logstream.StreamRequest/logstream.LogMessage", stream.Input, stream.Output)
	}
	if stream.ClientStreaming || !stream.ServerStreaming {
		t.Errorf("streaming flags = client:%t server:%t, want client:false server:true", stream.ClientStreaming, stream.ServerStreaming)
	}
	if stream.HTTP == nil {
		t.Fatal("StreamLogs HTTP annotation missing")
	}
	if stream.HTTP.Method != "POST" || stream.HTTP.Path != "/v1/logs/stream" || stream.HTTP.Body != "*" {
		t.Errorf("HTTP rule = %+v, want POST /v1/logs/stream body=*", *stream.HTTP)
	}
}

func TestBuildInfoValidationFlagsMissingAnnotation(t *testing.T) {
	info := mustBuildInfo(t)

	if info.Services[0].Methods[1].HTTP != nil {
		t.Error("NoAnno should have no HTTP rule")
	}
	if info.Validation.Valid {
		t.Error("Validation.Valid should be false when a method lacks the http annotation")
	}
	want := "logstream.LogService/NoAnno"
	if len(info.Validation.MethodsMissingHTTPAnnotation) != 1 || info.Validation.MethodsMissingHTTPAnnotation[0] != want {
		t.Errorf("MethodsMissingHTTPAnnotation = %v, want [%s]", info.Validation.MethodsMissingHTTPAnnotation, want)
	}
}

func TestBuildInfoRejectsInvalidInput(t *testing.T) {
	if _, err := BuildInfo("bad.pb", []byte{0xFF, 0xFF, 0xFF}); err == nil {
		t.Error("expected error for non-protobuf bytes")
	}

	empty, err := proto.Marshal(&descriptorpb.FileDescriptorSet{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildInfo("empty.pb", empty); err == nil {
		t.Error("expected error for empty descriptor set")
	}
}

func TestBuildInfoRejectsMissingImports(t *testing.T) {
	// The file alone, without its google/api/annotations.proto dependency —
	// what `protoc --descriptor_set_out` produces without --include_imports.
	data, err := proto.Marshal(&descriptorpb.FileDescriptorSet{
		File: []*descriptorpb.FileDescriptorProto{testFileProto()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildInfo("partial.pb", data); err == nil {
		t.Error("expected error for descriptor set missing imports")
	}
}

func TestFilter(t *testing.T) {
	info := mustBuildInfo(t)

	all, err := info.Filter("", "")
	if err != nil || len(all.Services) != 1 {
		t.Fatalf("unfiltered: err=%v services=%d", err, len(all.Services))
	}

	svcOnly, err := info.Filter("logstream.LogService", "")
	if err != nil || len(svcOnly.Services) != 1 || len(svcOnly.Services[0].Methods) != 2 {
		t.Fatalf("service filter failed: err=%v, %+v", err, svcOnly)
	}

	one, err := info.Filter("logstream.LogService", "StreamLogs")
	if err != nil {
		t.Fatalf("method filter: %v", err)
	}
	if len(one.Services[0].Methods) != 1 || one.Services[0].Methods[0].Name != "StreamLogs" {
		t.Errorf("method filter returned %+v", one.Services[0].Methods)
	}

	// Filtering must not mutate the cached Info.
	if len(info.Services[0].Methods) != 2 {
		t.Error("Filter mutated the original Info")
	}

	if _, err := info.Filter("nope.Service", ""); !errors.Is(err, ErrServiceNotFound) {
		t.Errorf("unknown service: got %v, want ErrServiceNotFound", err)
	}
	if _, err := info.Filter("logstream.LogService", "Nope"); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("unknown method: got %v, want ErrMethodNotFound", err)
	}
}

func TestMessageSchemas(t *testing.T) {
	info := mustBuildInfo(t)

	messages, enums, err := info.MessageSchemas([]string{"logstream.StreamRequest", "logstream.LogMessage"})
	if err != nil {
		t.Fatalf("MessageSchemas: %v", err)
	}

	// Transitive closure: roots plus Options (referenced by StreamRequest.options).
	for _, want := range []string{"logstream.StreamRequest", "logstream.LogMessage", "logstream.Options"} {
		if _, ok := messages[want]; !ok {
			t.Errorf("missing message schema %s (got %v)", want, mapKeys(messages))
		}
	}
	if _, ok := enums["logstream.Level"]; !ok {
		t.Errorf("missing enum logstream.Level")
	} else if len(enums["logstream.Level"].Values) != 2 {
		t.Errorf("Level values = %+v, want 2", enums["logstream.Level"].Values)
	}

	fields := make(map[string]FieldInfo)
	for _, f := range messages["logstream.StreamRequest"].Fields {
		fields[f.Name] = f
	}
	if f := fields["filter"]; f.Type != "string" || f.Number != 1 {
		t.Errorf("filter = %+v", f)
	}
	if f := fields["level"]; f.Type != "enum" || f.TypeName != "logstream.Level" {
		t.Errorf("level = %+v", f)
	}
	if f := fields["options"]; f.Type != "message" || f.TypeName != "logstream.Options" {
		t.Errorf("options = %+v", f)
	}
	if f := fields["labels"]; f.Type != "map<string, string>" || f.Repeated {
		t.Errorf("labels = %+v", f)
	}
	if f := fields["tags"]; !f.Repeated || f.Type != "string" {
		t.Errorf("tags = %+v", f)
	}
	if f := fields["app"]; f.Oneof != "target" {
		t.Errorf("app = %+v, want oneof target", f)
	}

	if _, _, err := info.MessageSchemas([]string{"no.such.Type"}); err == nil {
		t.Error("expected error for unknown root type")
	}
}

func mapKeys(m map[string]MessageInfo) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestStoreLoadValidatesAndServesInfo(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.pb")
	if err := os.WriteFile(good, testDescriptorSet(t), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.pb")
	if err := os.WriteFile(bad, []byte{0xFF, 0xFF}, 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewStore(logger.New(logger.Options{Level: "error"}))

	if err := store.LoadFromFile("good.pb", good); err != nil {
		t.Fatalf("LoadFromFile(good): %v", err)
	}
	info, err := store.Info("good.pb")
	if err != nil || info.Name != "good.pb" {
		t.Fatalf("Info(good.pb): info=%+v err=%v", info, err)
	}

	// Raw bytes must be byte-identical to the file (the WASM plugin contract).
	data, err := store.Get("good.pb")
	if err != nil {
		t.Fatal(err)
	}
	fileData, _ := os.ReadFile(good)
	if string(data) != string(fileData) {
		t.Error("stored descriptor bytes differ from file contents")
	}

	if err := store.LoadFromFile("bad.pb", bad); err == nil {
		t.Error("LoadFromFile should fail validation for invalid descriptor")
	}
	if _, err := store.Info("bad.pb"); err == nil {
		t.Error("invalid descriptor must not be stored")
	}
}
