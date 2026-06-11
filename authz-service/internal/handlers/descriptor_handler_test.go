package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/descriptors"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// testDescriptorSet builds the serialized equivalent of:
//
//	syntax = "proto3";
//	package echo;
//	import "google/api/annotations.proto";
//
//	message Ping { string text = 1; }
//	message Pong { string text = 1; }
//	service EchoService {
//	  rpc Echo(Ping) returns (Pong) {
//	    option (google.api.http) = { post: "/v1/echo" body: "*" };
//	  }
//	  rpc Bare(Ping) returns (Pong);
//	}
//
// including transitive imports, as `protoc --include_imports` would.
func testDescriptorSet(t *testing.T) []byte {
	t.Helper()

	echoOpts := &descriptorpb.MethodOptions{}
	proto.SetExtension(echoOpts, annotations.E_Http, &annotations.HttpRule{
		Pattern: &annotations.HttpRule_Post{Post: "/v1/echo"},
		Body:    "*",
	})

	textField := func() []*descriptorpb.FieldDescriptorProto {
		return []*descriptorpb.FieldDescriptorProto{{
			Name:   proto.String("text"),
			Number: proto.Int32(1),
			Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
			Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
		}}
	}

	file := &descriptorpb.FileDescriptorProto{
		Name:       proto.String("echo.proto"),
		Package:    proto.String("echo"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"google/api/annotations.proto"},
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: proto.String("Ping"), Field: textField()},
			{Name: proto.String("Pong"), Field: textField()},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: proto.String("EchoService"),
			Method: []*descriptorpb.MethodDescriptorProto{
				{
					Name:       proto.String("Echo"),
					InputType:  proto.String(".echo.Ping"),
					OutputType: proto.String(".echo.Pong"),
					Options:    echoOpts,
				},
				{
					Name:       proto.String("Bare"),
					InputType:  proto.String(".echo.Ping"),
					OutputType: proto.String(".echo.Pong"),
				},
			},
		}},
	}

	fdset := &descriptorpb.FileDescriptorSet{}
	var add func(fd protoreflect.FileDescriptor, seen map[string]bool)
	add = func(fd protoreflect.FileDescriptor, seen map[string]bool) {
		if seen[fd.Path()] {
			return
		}
		seen[fd.Path()] = true
		imports := fd.Imports()
		for i := 0; i < imports.Len(); i++ {
			add(imports.Get(i).FileDescriptor, seen)
		}
		fdset.File = append(fdset.File, protodesc.ToFileDescriptorProto(fd))
	}
	add(annotations.File_google_api_annotations_proto, map[string]bool{})
	fdset.File = append(fdset.File, file)

	data, err := proto.Marshal(fdset)
	if err != nil {
		t.Fatalf("marshal test descriptor set: %v", err)
	}
	return data
}

func newTestDescriptorHandler(t *testing.T) *DescriptorHandler {
	t.Helper()
	log := logger.New(logger.Options{Level: "error"})

	path := filepath.Join(t.TempDir(), "echo.pb")
	if err := os.WriteFile(path, testDescriptorSet(t), 0o600); err != nil {
		t.Fatal(err)
	}

	store := descriptors.NewStore(log)
	if err := store.LoadFromFile("echo.pb", path); err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	return NewDescriptorHandler(store, log)
}

func getJSON(t *testing.T, h http.Handler, url string, wantStatus int) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
	if rec.Code != wantStatus {
		t.Fatalf("GET %s: status = %d, want %d (body: %s)", url, rec.Code, wantStatus, rec.Body.String())
	}
	if wantStatus != http.StatusOK {
		return nil
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("GET %s: invalid JSON: %v", url, err)
	}
	return body
}

func TestDescriptorJSONFullView(t *testing.T) {
	h := newTestDescriptorHandler(t)
	body := getJSON(t, h, "/descriptors/echo.pb?format=json", http.StatusOK)

	services, _ := body["services"].([]any)
	if len(services) != 1 {
		t.Fatalf("services = %v, want 1 entry", body["services"])
	}
	svc := services[0].(map[string]any)
	if svc["name"] != "echo.EchoService" {
		t.Errorf("service name = %v", svc["name"])
	}
	methods := svc["methods"].([]any)
	if len(methods) != 2 {
		t.Fatalf("methods = %v, want 2", methods)
	}
	echo := methods[0].(map[string]any)
	httpRule, _ := echo["http"].(map[string]any)
	if httpRule == nil || httpRule["method"] != "POST" || httpRule["path"] != "/v1/echo" {
		t.Errorf("Echo http rule = %v", echo["http"])
	}

	validation := body["validation"].(map[string]any)
	if validation["valid"] != false {
		t.Errorf("validation.valid = %v, want false (Bare has no annotation)", validation["valid"])
	}
	missing := validation["methods_missing_http_annotation"].([]any)
	if len(missing) != 1 || missing[0] != "echo.EchoService/Bare" {
		t.Errorf("missing annotations = %v", missing)
	}

	// No include=messages → schemas omitted.
	if _, ok := body["messages"]; ok {
		t.Error("messages should be omitted without include=messages")
	}
}

func TestDescriptorJSONFilters(t *testing.T) {
	h := newTestDescriptorHandler(t)

	body := getJSON(t, h, "/descriptors/echo.pb?format=json&service=echo.EchoService&method=Echo", http.StatusOK)
	services := body["services"].([]any)
	methods := services[0].(map[string]any)["methods"].([]any)
	if len(methods) != 1 || methods[0].(map[string]any)["name"] != "Echo" {
		t.Errorf("filtered methods = %v, want only Echo", methods)
	}

	getJSON(t, h, "/descriptors/echo.pb?format=json&service=unknown.Svc", http.StatusNotFound)
	getJSON(t, h, "/descriptors/echo.pb?format=json&service=echo.EchoService&method=Nope", http.StatusNotFound)
	getJSON(t, h, "/descriptors/echo.pb?format=json&method=Echo", http.StatusBadRequest)
	getJSON(t, h, "/descriptors/missing.pb?format=json", http.StatusNotFound)
}

func TestDescriptorJSONIncludeMessages(t *testing.T) {
	h := newTestDescriptorHandler(t)
	body := getJSON(t, h, "/descriptors/echo.pb?format=json&service=echo.EchoService&method=Echo&include=messages", http.StatusOK)

	messages, _ := body["messages"].(map[string]any)
	if messages == nil {
		t.Fatal("messages missing from response")
	}
	for _, want := range []string{"echo.Ping", "echo.Pong"} {
		msg, ok := messages[want].(map[string]any)
		if !ok {
			t.Fatalf("message %s missing (got %v)", want, messages)
		}
		fields := msg["fields"].([]any)
		if len(fields) != 1 {
			t.Fatalf("%s fields = %v", want, fields)
		}
		f := fields[0].(map[string]any)
		if f["name"] != "text" || f["type"] != "string" || f["number"] != float64(1) {
			t.Errorf("%s field = %v", want, f)
		}
	}
}

func TestDescriptorBinaryUnchanged(t *testing.T) {
	h := newTestDescriptorHandler(t)

	// Default (binary) format must serve the raw bytes untouched.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/descriptors/echo.pb", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("binary GET status = %d", rec.Code)
	}
	if rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("Content-Type = %s", rec.Header().Get("Content-Type"))
	}
	if rec.Body.String() != string(testDescriptorSet(t)) {
		t.Error("binary response differs from descriptor bytes")
	}
}
