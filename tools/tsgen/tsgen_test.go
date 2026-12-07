package tsgen

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type inner struct {
	A int `json:"a"`
}

type Embedded struct {
	Shared string `json:"shared"`
}

type sample struct {
	Embedded
	Name    string            `json:"name"`
	Opt     string            `json:"opt,omitempty"`
	Skip    int               `json:"-"`
	When    time.Time         `json:"when"`
	Addr    netip.Addr        `json:"addr"`
	List    []inner           `json:"list"`
	Ptr     *inner            `json:"ptr"`
	Counts  map[string]uint64 `json:"counts"`
	Rows    [][]any           `json:"rows"`
	Any     any               `json:"any"`
	private int
}

type api struct{}

func (api) Get(id uint64, filter string) (sample, error) { return sample{}, nil }
func (api) Stop()                                        {}

func TestGenerate(t *testing.T) {
	g := Generator{Overrides: map[string]string{"sample.Rows": "Row[]"}}
	out, err := g.Generate("header", Methods(api{}, map[string][]string{"Get": {"id", "filter"}}))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		"// header\n",
		"export interface sample {\n  shared: string;\n  name: string;\n  opt?: string;\n  when: string;\n  addr: string;\n  list: inner[] | null;\n  ptr: inner | null;\n  counts: Record<string, number> | null;\n  rows: Row[];\n  any: unknown;\n}\n",
		"export interface inner {\n  a: number;\n}\n",
		"  Get(id: number, filter: string): Promise<sample>;\n",
		"  Stop(): Promise<void>;\n",
		`"Get",`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "Skip") || strings.Contains(s, "private") {
		t.Errorf("output has fields encoding/json leaves out:\n%s", s)
	}
}

type clashA struct{ V int }

func TestNameClash(t *testing.T) {
	type clashA struct{ W int } // same name, different type
	type both struct {
		X clashA
		Y clashAOuter
	}
	g := Generator{}
	_, err := g.Generate("h", []Method{{Name: "M", Result: reflect.TypeFor[both]()}})
	if err == nil || !strings.Contains(err.Error(), "clashA") {
		t.Fatalf("want a name clash error, got %v", err)
	}
}

type clashAOuter = clashA
