// Descriptor inspection: parses a FileDescriptorSet into a queryable, JSON-ready
// view of its services, methods, and message schemas.
//
// Parsing doubles as validation. protodesc.NewFiles fully resolves the set —
// every import and type reference — so it fails on exactly the artifacts that
// would later break the WASM plugin in fail-closed mode (truncated files, or
// sets built without --include_imports). The validation rules mirror the
// plugin's runtime checks documented in wasm-plugin/DESCRIPTOR_VALIDATION.md;
// keep the two in sync.
package descriptors

import (
	"errors"
	"fmt"
	"sort"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// Sentinel errors for filtered lookups, mapped to HTTP 404 by the handler.
var (
	ErrServiceNotFound = errors.New("service not found in descriptor")
	ErrMethodNotFound  = errors.New("method not found in service")
)

// Info is the parsed, validated view of one descriptor set. It is built once
// when the descriptor loads and is immutable afterwards, so it can be served
// concurrently without locking.
type Info struct {
	Name       string         `json:"name"`
	Files      []string       `json:"files"`
	Services   []ServiceInfo  `json:"services"`
	Validation ValidationInfo `json:"validation"`

	// files retains the resolved registry for on-demand message-schema lookups.
	files *protoregistry.Files
}

// ServiceInfo describes one gRPC service and its methods.
type ServiceInfo struct {
	Name    string       `json:"name"` // fully qualified, e.g. "logstream.LogService"
	Methods []MethodInfo `json:"methods"`
}

// MethodInfo describes one RPC method.
type MethodInfo struct {
	Name            string    `json:"name"`
	Input           string    `json:"input"`  // fully qualified message name
	Output          string    `json:"output"` // fully qualified message name
	ClientStreaming bool      `json:"client_streaming"`
	ServerStreaming bool      `json:"server_streaming"`
	HTTP            *HTTPRule `json:"http"` // null when the google.api.http annotation is absent
}

// HTTPRule is the flattened google.api.http annotation of a method.
type HTTPRule struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   string `json:"body,omitempty"`
}

// ValidationInfo reports whether the descriptor satisfies the WASM plugin's
// fail-closed contract. The set itself is always structurally valid here
// (parse failures are load errors); Valid is false only when methods lack the
// google.api.http annotation the plugin requires.
type ValidationInfo struct {
	Valid                        bool     `json:"valid"`
	MethodsMissingHTTPAnnotation []string `json:"methods_missing_http_annotation"`
}

// MessageInfo describes a message type's fields.
type MessageInfo struct {
	Name   string      `json:"name"` // fully qualified
	Fields []FieldInfo `json:"fields"`
}

// FieldInfo describes one message field.
type FieldInfo struct {
	Name     string `json:"name"`
	Number   int32  `json:"number"`
	Type     string `json:"type"`                // protobuf kind, e.g. "string", "int64", "message", or "map<string, int64>"
	TypeName string `json:"type_name,omitempty"` // fully qualified name for message/enum fields
	Repeated bool   `json:"repeated,omitempty"`
	Optional bool   `json:"optional,omitempty"` // proto3 explicit `optional`
	Oneof    string `json:"oneof,omitempty"`    // containing oneof, if any
}

// EnumInfo describes an enum type's values.
type EnumInfo struct {
	Name   string      `json:"name"` // fully qualified
	Values []EnumValue `json:"values"`
}

// EnumValue is one enum constant.
type EnumValue struct {
	Name   string `json:"name"`
	Number int32  `json:"number"`
}

// BuildInfo parses and validates a serialized FileDescriptorSet. An error here
// means the descriptor would also be unusable by the WASM plugin: not a
// descriptor set at all, or missing transitive imports (built without
// --include_imports).
func BuildInfo(name string, data []byte) (*Info, error) {
	fdset := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(data, fdset); err != nil {
		return nil, fmt.Errorf("not a valid FileDescriptorSet: %w", err)
	}
	if len(fdset.GetFile()) == 0 {
		return nil, errors.New("descriptor set contains no files")
	}

	files, err := protodesc.NewFiles(fdset)
	if err != nil {
		return nil, fmt.Errorf("incomplete descriptor set (built without --include_imports?): %w", err)
	}

	info := &Info{
		Name:       name,
		files:      files,
		Validation: ValidationInfo{Valid: true, MethodsMissingHTTPAnnotation: []string{}},
	}

	files.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		info.Files = append(info.Files, fd.Path())
		svcs := fd.Services()
		for i := 0; i < svcs.Len(); i++ {
			info.Services = append(info.Services, info.buildService(svcs.Get(i)))
		}
		return true
	})

	// RangeFiles iteration order is unspecified; sort for stable JSON output.
	sort.Strings(info.Files)
	sort.Slice(info.Services, func(a, b int) bool { return info.Services[a].Name < info.Services[b].Name })
	sort.Strings(info.Validation.MethodsMissingHTTPAnnotation)

	return info, nil
}

func (i *Info) buildService(sd protoreflect.ServiceDescriptor) ServiceInfo {
	svc := ServiceInfo{Name: string(sd.FullName())}
	methods := sd.Methods()
	for m := 0; m < methods.Len(); m++ {
		md := methods.Get(m)
		mi := MethodInfo{
			Name:            string(md.Name()),
			Input:           string(md.Input().FullName()),
			Output:          string(md.Output().FullName()),
			ClientStreaming: md.IsStreamingClient(),
			ServerStreaming: md.IsStreamingServer(),
			HTTP:            httpRule(md),
		}
		if mi.HTTP == nil {
			i.Validation.Valid = false
			i.Validation.MethodsMissingHTTPAnnotation = append(
				i.Validation.MethodsMissingHTTPAnnotation,
				svc.Name+"/"+mi.Name,
			)
		}
		svc.Methods = append(svc.Methods, mi)
	}
	return svc
}

// httpRule extracts the google.api.http annotation from a method, or nil if
// absent. An annotation with an empty pattern counts as absent: the WASM
// plugin needs both an HTTP method and a path to reconstruct the subrequest.
func httpRule(md protoreflect.MethodDescriptor) *HTTPRule {
	opts, ok := md.Options().(*descriptorpb.MethodOptions)
	if !ok || opts == nil || !proto.HasExtension(opts, annotations.E_Http) {
		return nil
	}
	rule, _ := proto.GetExtension(opts, annotations.E_Http).(*annotations.HttpRule)
	if rule == nil {
		return nil
	}

	var method, path string
	switch p := rule.GetPattern().(type) {
	case *annotations.HttpRule_Get:
		method, path = "GET", p.Get
	case *annotations.HttpRule_Put:
		method, path = "PUT", p.Put
	case *annotations.HttpRule_Post:
		method, path = "POST", p.Post
	case *annotations.HttpRule_Delete:
		method, path = "DELETE", p.Delete
	case *annotations.HttpRule_Patch:
		method, path = "PATCH", p.Patch
	case *annotations.HttpRule_Custom:
		method, path = p.Custom.GetKind(), p.Custom.GetPath()
	}
	if method == "" || path == "" {
		return nil
	}

	return &HTTPRule{Method: method, Path: path, Body: rule.GetBody()}
}

// Filter returns a copy of the Info narrowed to one service (and optionally
// one method of it). Empty service means no filtering. The Validation block
// always reflects the whole descriptor, not just the filtered slice.
func (i *Info) Filter(service, method string) (*Info, error) {
	if service == "" {
		return i, nil
	}

	for _, svc := range i.Services {
		if svc.Name != service {
			continue
		}
		if method != "" {
			for _, m := range svc.Methods {
				if m.Name == method {
					svc.Methods = []MethodInfo{m}
					return i.withServices(svc), nil
				}
			}
			return nil, fmt.Errorf("%w: %s/%s", ErrMethodNotFound, service, method)
		}
		return i.withServices(svc), nil
	}
	return nil, fmt.Errorf("%w: %s", ErrServiceNotFound, service)
}

// withServices returns a shallow copy of the Info with the given services.
func (i *Info) withServices(svcs ...ServiceInfo) *Info {
	out := *i
	out.Services = svcs
	return &out
}

// MessageSchemas resolves the given root message types (typically the
// input/output of selected methods) and every message/enum type reachable from
// their fields, transitively. Results are keyed by fully qualified name; the
// maps double as the visited set, so recursive messages terminate.
func (i *Info) MessageSchemas(roots []string) (map[string]MessageInfo, map[string]EnumInfo, error) {
	messages := make(map[string]MessageInfo)
	enums := make(map[string]EnumInfo)

	var visit func(name protoreflect.FullName) error
	visit = func(name protoreflect.FullName) error {
		if _, ok := messages[string(name)]; ok {
			return nil
		}
		desc, err := i.files.FindDescriptorByName(name)
		if err != nil {
			return fmt.Errorf("message %q not found in descriptor: %w", name, err)
		}
		md, ok := desc.(protoreflect.MessageDescriptor)
		if !ok {
			return fmt.Errorf("%q is not a message type", name)
		}

		mi := MessageInfo{Name: string(name), Fields: []FieldInfo{}}
		messages[string(name)] = mi // placeholder reserves the visited slot before recursing

		fields := md.Fields()
		for f := 0; f < fields.Len(); f++ {
			fd := fields.Get(f)
			fi, refs := buildField(fd)
			mi.Fields = append(mi.Fields, fi)

			for _, ref := range refs {
				switch r := ref.(type) {
				case protoreflect.MessageDescriptor:
					if err := visit(r.FullName()); err != nil {
						return err
					}
				case protoreflect.EnumDescriptor:
					enums[string(r.FullName())] = buildEnum(r)
				}
			}
		}
		messages[string(name)] = mi
		return nil
	}

	for _, root := range roots {
		if err := visit(protoreflect.FullName(root)); err != nil {
			return nil, nil, err
		}
	}
	return messages, enums, nil
}

// buildField describes one field and returns the message/enum descriptors it
// references, for transitive schema collection.
func buildField(fd protoreflect.FieldDescriptor) (FieldInfo, []protoreflect.Descriptor) {
	fi := FieldInfo{
		Name:     string(fd.Name()),
		Number:   int32(fd.Number()),
		Optional: fd.HasOptionalKeyword(),
	}
	if oneof := fd.ContainingOneof(); oneof != nil && !oneof.IsSynthetic() {
		fi.Oneof = string(oneof.Name())
	}

	var refs []protoreflect.Descriptor

	if fd.IsMap() {
		key := fd.MapKey()
		value := fd.MapValue()
		valueType := value.Kind().String()
		switch value.Kind() {
		case protoreflect.MessageKind, protoreflect.GroupKind:
			valueType = string(value.Message().FullName())
			refs = append(refs, value.Message())
		case protoreflect.EnumKind:
			valueType = string(value.Enum().FullName())
			refs = append(refs, value.Enum())
		}
		fi.Type = fmt.Sprintf("map<%s, %s>", key.Kind().String(), valueType)
		return fi, refs
	}

	fi.Repeated = fd.Cardinality() == protoreflect.Repeated
	fi.Type = fd.Kind().String()
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		fi.TypeName = string(fd.Message().FullName())
		refs = append(refs, fd.Message())
	case protoreflect.EnumKind:
		fi.TypeName = string(fd.Enum().FullName())
		refs = append(refs, fd.Enum())
	}
	return fi, refs
}

func buildEnum(ed protoreflect.EnumDescriptor) EnumInfo {
	ei := EnumInfo{Name: string(ed.FullName()), Values: []EnumValue{}}
	values := ed.Values()
	for v := 0; v < values.Len(); v++ {
		val := values.Get(v)
		ei.Values = append(ei.Values, EnumValue{Name: string(val.Name()), Number: int32(val.Number())})
	}
	return ei
}
