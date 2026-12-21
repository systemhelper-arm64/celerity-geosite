package crs

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"testing"
)

// strList accepts both array and scalar forms of sing-box listable fields
// (the fixture uses scalars, e.g. "domain_suffix": "cn").
type strList []string

func (l *strList) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*l = []string{s}
		return nil
	}
	var xs []string
	if err := json.Unmarshal(b, &xs); err != nil {
		return err
	}
	*l = xs
	return nil
}

// jsonRule is a neutral view of the shared source-rule-set fixture
// (tests/vectors/ruleset_test.json — the same document the Python writer
// round-trips into tests/vectors/ruleset_test.crs).
type jsonRule struct {
	Type          string     `json:"type"`
	Mode          string     `json:"mode"`
	Invert        bool       `json:"invert"`
	Rules         []jsonRule `json:"rules"`
	Domain        strList    `json:"domain"`
	DomainSuffix  strList    `json:"domain_suffix"`
	DomainKeyword strList    `json:"domain_keyword"`
	DomainRegex   strList    `json:"domain_regex"`
	IPCIDR        strList    `json:"ip_cidr"`
	QueryType     []any      `json:"query_type"`
}

var qtypeNames = map[string]uint16{
	"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
	"AAAA": 28, "SRV": 33, "SVCB": 64, "HTTPS": 65, "ANY": 255,
}

func mapRules(in []jsonRule) []Rule {
	out := make([]Rule, 0, len(in))
	for _, r := range in {
		var cr Rule
		if r.Type == "logical" {
			cr.Mode = r.Mode
			cr.Invert = r.Invert
			cr.Children = mapRules(r.Rules)
		} else {
			cr.Domain = r.Domain
			cr.DomainSuffix = r.DomainSuffix
			cr.DomainKeyword = r.DomainKeyword
			cr.DomainRegex = r.DomainRegex
			cr.IPCIDR = r.IPCIDR
			for _, q := range r.QueryType {
				switch v := q.(type) {
				case float64:
					cr.QueryType = append(cr.QueryType, uint16(v))
				case string:
					n, ok := qtypeNames[v]
					if !ok {
						continue
					}
					cr.QueryType = append(cr.QueryType, n)
				}
			}
			if r.Invert {
				cr.Invert = true
			}
		}
		out = append(out, cr)
	}
	return out
}

// TestWriteMatchesPythonFixture pins byte equality between this writer and
// tests/vectors/ruleset_test.crs, which was generated from the same JSON
// fixture by scripts/mkruleset.py (the Python writer).
func TestWriteMatchesPythonFixture(t *testing.T) {
	raw, err := os.ReadFile("../../tests/vectors/ruleset_test.json")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("shared fixture lives in the celerity repo only (fork checkout)")
	}
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	want, err := os.ReadFile("../../tests/vectors/ruleset_test.crs")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("shared fixture lives in the celerity repo only (fork checkout)")
	}
	if err != nil {
		t.Fatalf("read python fixture: %v (generate with: python3 scripts/mkruleset.py tests/vectors/ruleset_test.json tests/vectors/ruleset_test.crs)", err)
	}
	var doc struct {
		Rules []jsonRule `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	if len(doc.Rules) != 6 {
		t.Fatalf("expected 6 fixture rules, got %d", len(doc.Rules))
	}
	rules := mapRules(doc.Rules)
	var buf bytes.Buffer
	if err := Write(&buf, rules); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("Go writer output differs from the python fixture\n go:  %d bytes\nwant: %d bytes", buf.Len(), len(want))
	}
}

// TestWriteCoverageBranches pins the writer against a Python-generated
// fixture covering the branches the shared fixture does not: sub-only
// (leading-dot) suffixes and the invert flag on default + logical rules.
// The shared runtime fixture stays semantics-neutral; this one is Go-only.
func TestWriteCoverageBranches(t *testing.T) {
	raw, err := os.ReadFile("testdata/coverage.json")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("coverage fixture lives in the celerity repo only (fork checkout)")
	}
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	want, err := os.ReadFile("testdata/coverage.crs")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("coverage fixture lives in the celerity repo only (fork checkout)")
	}
	if err != nil {
		t.Fatalf("read python fixture: %v (generate with: python3 scripts/mkruleset.py rulesets/crs/testdata/coverage.json rulesets/crs/testdata/coverage.crs)", err)
	}
	var doc struct {
		Rules []jsonRule `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	rules := mapRules(doc.Rules)
	var buf bytes.Buffer
	if err := Write(&buf, rules); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("Go writer output differs from the python fixture\n go:  %d bytes\nwant: %d bytes", buf.Len(), len(want))
	}
}

func TestWriteRejects(t *testing.T) {
	if err := Write(&bytes.Buffer{}, nil); err == nil || err.Error() != "crs: empty rule-set" {
		t.Fatalf("empty rule-set: got %v", err)
	}
	var sink bytes.Buffer
	if err := Write(&sink, []Rule{{Domain: []string{""}}}); err == nil || err.Error() != "crs: empty string" {
		t.Fatalf("empty string: got %v", err)
	}
	if err := Write(&sink, []Rule{{Domain: []string{strings257()}}}); err == nil || err.Error() != "crs: string too long (257 bytes)" {
		t.Fatalf("string too long: got %v", err)
	}
	if err := Write(&sink, []Rule{{IPCIDR: []string{"not-a-cidr"}}}); err == nil || err.Error() != `crs: bad cidr "not-a-cidr"` {
		t.Fatalf("bad cidr: got %v", err)
	}
	if err := Write(&sink, []Rule{{Mode: "xor", Children: nil}}); err == nil || err.Error() != `crs: bad mode "xor"` {
		t.Fatalf("bad mode: got %v", err)
	}
	if err := Write(&sink, []Rule{{Mode: "and", Children: nil}}); err == nil || err.Error() != "crs: logical rule needs 1..65535 children" {
		t.Fatalf("empty children: got %v", err)
	}
	deep := make([]Rule, 1)
	for i := 0; i < maxDepth+1; i++ {
		deep = []Rule{{Mode: "and", Children: deep}}
	}
	if err := Write(&sink, deep); err == nil || err.Error() != "crs: nesting too deep (>16)" {
		t.Fatalf("nesting: got %v", err)
	}
}

func strings257() string {
	s := make([]byte, 257)
	for i := range s {
		s[i] = 'a'
	}
	return string(s)
}
