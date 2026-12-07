// Package tsgen writes TypeScript declarations for the Go values the
// interface receives as JSON, and for the methods bound to it, so the two
// sides cannot drift apart unnoticed.
//
// Types follow encoding/json: field names come from json tags, omitempty
// fields are optional, nil slices, maps and pointers are null, and values
// that marshal themselves as text (time.Time, netip.Addr) are strings.
package tsgen

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Param is one argument of a bound method.
type Param struct {
	Name string
	Type reflect.Type
}

// Method is a bound method: its arguments and the result it resolves to.
// Result is nil when the method returns nothing (or only an error).
type Method struct {
	Name   string
	Params []Param
	Result reflect.Type
}

// Generator collects the named Go types reachable from the methods and
// writes one TypeScript interface for each.
type Generator struct {
	// Overrides replaces the TypeScript type of a struct field, keyed by
	// "<Go type name>.<Go field name>", for values reflection cannot
	// describe, such as a []any used as a tuple.
	Overrides map[string]string
	// Preamble is written after the header, before the interfaces.
	Preamble string

	names map[string]reflect.Type // TS name -> Go type, to catch clashes
	order []reflect.Type          // named structs in order of first use
	err   error
}

var (
	timeType          = reflect.TypeFor[time.Time]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	jsonMarshalerType = reflect.TypeFor[json.Marshaler]()
)

// Methods lists the exported methods of v's type, with parameter names
// from names (method -> names in order; missing ones become argN). A
// trailing error result is dropped: the call rejects instead.
func Methods(v any, names map[string][]string) []Method {
	t := reflect.TypeOf(v)
	errType := reflect.TypeFor[error]()
	var out []Method
	for i := range t.NumMethod() {
		m := t.Method(i)
		ft := m.Type // includes the receiver
		meth := Method{Name: m.Name}
		for j := 1; j < ft.NumIn(); j++ {
			name := fmt.Sprintf("arg%d", j)
			if ns := names[m.Name]; j-1 < len(ns) && ns[j-1] != "" && ns[j-1] != "_" {
				name = ns[j-1]
			}
			meth.Params = append(meth.Params, Param{Name: name, Type: ft.In(j)})
		}
		res := make([]reflect.Type, 0, ft.NumOut())
		for j := range ft.NumOut() {
			res = append(res, ft.Out(j))
		}
		if n := len(res); n > 0 && res[n-1] == errType {
			res = res[:n-1]
		}
		if len(res) == 1 {
			meth.Result = res[0]
		}
		out = append(out, meth)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Generate returns the TypeScript module: an interface per named struct
// and a Backend interface with one promise-returning method per Method.
func (g *Generator) Generate(header string, methods []Method) ([]byte, error) {
	g.names = map[string]reflect.Type{}
	g.order = nil
	g.err = nil

	// Resolve every signature first so the structs are known, in order.
	type sig struct{ params, result string }
	sigs := make([]sig, len(methods))
	for i, m := range methods {
		var ps []string
		for _, p := range m.Params {
			ps = append(ps, p.Name+": "+g.ts(p.Type))
		}
		res := "void"
		if m.Result != nil {
			res = g.ts(m.Result)
		}
		sigs[i] = sig{strings.Join(ps, ", "), res}
	}

	var body bytes.Buffer
	for i := 0; i < len(g.order); i++ { // order grows while fields are resolved
		g.writeStruct(&body, g.order[i])
	}
	if g.err != nil {
		return nil, g.err
	}

	var b bytes.Buffer
	for _, line := range strings.Split(strings.TrimSpace(header), "\n") {
		b.WriteString("// " + line + "\n")
	}
	b.WriteString("\n")
	if g.Preamble != "" {
		b.WriteString(strings.TrimSpace(g.Preamble) + "\n\n")
	}
	b.Write(body.Bytes())
	b.WriteString("/** The methods the Go backend binds to the interface. */\n")
	b.WriteString("export interface Backend {\n")
	for i, m := range methods {
		fmt.Fprintf(&b, "  %s(%s): Promise<%s>;\n", m.Name, sigs[i].params, sigs[i].result)
	}
	b.WriteString("}\n\n")
	b.WriteString("export const backendMethods = [\n")
	for _, m := range methods {
		fmt.Fprintf(&b, "  %q,\n", m.Name)
	}
	b.WriteString("] as const satisfies readonly (keyof Backend)[];\n")
	return b.Bytes(), nil
}

func (g *Generator) fail(format string, args ...any) string {
	if g.err == nil {
		g.err = fmt.Errorf(format, args...)
	}
	return "unknown"
}

// ts returns the TypeScript type for a value of type t as encoding/json
// writes it.
func (g *Generator) ts(t reflect.Type) string {
	if t == timeType {
		return "string"
	}
	if t.Kind() != reflect.Pointer && t.Kind() != reflect.Interface {
		if t.Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(jsonMarshalerType) {
			return g.fail("tsgen: %s marshals itself to JSON; describe it with an override", t)
		}
		if t.Implements(textMarshalerType) || reflect.PointerTo(t).Implements(textMarshalerType) {
			return "string"
		}
	}
	switch t.Kind() {
	case reflect.Bool:
		return "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return "number"
	case reflect.String:
		return "string"
	case reflect.Interface:
		return "unknown"
	case reflect.Pointer:
		return g.ts(t.Elem()) + " | null"
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return "string | null" // base64
		}
		return arrayOf(g.ts(t.Elem())) + " | null"
	case reflect.Array:
		return arrayOf(g.ts(t.Elem()))
	case reflect.Map:
		if k := t.Key().Kind(); k != reflect.String && !(k >= reflect.Int && k <= reflect.Uint64) {
			return g.fail("tsgen: map key %s is not a string or integer", t.Key())
		}
		return "Record<string, " + g.ts(t.Elem()) + "> | null"
	case reflect.Struct:
		if t.Name() == "" {
			var b bytes.Buffer
			b.WriteString("{ ")
			for _, f := range g.fields(t) {
				fmt.Fprintf(&b, "%s: %s; ", f.name+f.opt, f.ts)
			}
			b.WriteString("}")
			return b.String()
		}
		return g.named(t)
	}
	return g.fail("tsgen: cannot describe %s (%s)", t, t.Kind())
}

func arrayOf(elem string) string {
	if strings.ContainsAny(elem, " |") {
		return "(" + elem + ")[]"
	}
	return elem + "[]"
}

func (g *Generator) named(t reflect.Type) string {
	name := t.Name()
	if prev, ok := g.names[name]; ok {
		if prev != t {
			return g.fail("tsgen: %s and %s would both be named %s", prev, t, name)
		}
		return name
	}
	g.names[name] = t
	g.order = append(g.order, t)
	return name
}

type field struct {
	name, opt, ts, goName string
}

// fields lists the JSON members of struct t, embedded structs flattened.
func (g *Generator) fields(t reflect.Type) []field {
	var out []field
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				out = append(out, g.fields(ft)...)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fl := field{name: name, goName: f.Name}
		if hasOpt(opts, "omitempty") || hasOpt(opts, "omitzero") {
			fl.opt = "?"
		}
		if o, ok := g.Overrides[t.Name()+"."+f.Name]; ok && t.Name() != "" {
			fl.ts = o
		} else if hasOpt(opts, "string") {
			fl.ts = "string"
		} else {
			fl.ts = g.ts(f.Type)
		}
		out = append(out, fl)
	}
	return out
}

func hasOpt(opts, want string) bool {
	for o := range strings.SplitSeq(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}

func (g *Generator) writeStruct(b *bytes.Buffer, t reflect.Type) {
	fmt.Fprintf(b, "/** Go: %s */\n", t.String())
	fmt.Fprintf(b, "export interface %s {\n", t.Name())
	for _, f := range g.fields(t) {
		fmt.Fprintf(b, "  %s%s: %s;\n", f.name, f.opt, f.ts)
	}
	b.WriteString("}\n\n")
}
