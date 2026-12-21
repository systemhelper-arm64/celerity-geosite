// Package crs writes the celerity rule-set container format (CRS version 1)
// documented in celerity's docs/ruleset-format.md. Standard library only.
//
// The byte layout mirrors scripts/mkconfig.py write_ruleset_crs; the two
// writers are pinned byte-identical by tests/vectors/ruleset_test.crs
// (generated from the same JSON fixture by the Python writer).
package crs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	crsMagic  = "CRS\x01"
	maxTotal  = 64 << 20
	maxDepth  = 16
	maxList   = 65535
	maxString = 255
)

// Rule is one headless rule. Mode "" (or "and") makes it a default rule;
// "and" / "or" make it a logical rule evaluated over Children. A leading '.'
// in a DomainSuffix entry marks a sub-domain-only suffix (the string is
// stored verbatim, dot included).
type Rule struct {
	Mode          string
	Invert        bool
	Children      []Rule
	Domain        []string
	DomainSuffix  []string
	DomainKeyword []string
	DomainRegex   []string
	IPCIDR        []string // "a.b.c.d/n" | "x::y/n" -> closed interval pair
	QueryType     []uint16
}

// Write serializes rules as a CRS container.
func Write(w io.Writer, rules []Rule) error {
	if len(rules) == 0 {
		return fmt.Errorf("crs: empty rule-set")
	}
	if len(rules) > maxList {
		return fmt.Errorf("crs: too many rules (%d > %d)", len(rules), maxList)
	}
	var body bytes.Buffer
	for i := range rules {
		if err := writeRule(&body, &rules[i], 1); err != nil {
			return err
		}
	}
	total := 12 + body.Len()
	if total > maxTotal {
		return fmt.Errorf("crs: rule-set exceeds the %d MiB size limit", maxTotal>>20)
	}
	var head bytes.Buffer
	head.WriteString(crsMagic)
	var num [4]byte
	binary.LittleEndian.PutUint32(num[:], uint32(total))
	head.Write(num[:])
	binary.LittleEndian.PutUint32(num[:], uint32(len(rules)))
	head.Write(num[:])
	if _, err := w.Write(head.Bytes()); err != nil {
		return err
	}
	_, err := w.Write(body.Bytes())
	return err
}

func flagsByte(invert bool) byte {
	if invert {
		return 1
	}
	return 0
}

func putCount(b *bytes.Buffer, n int) error {
	if n > maxList {
		return fmt.Errorf("crs: list too long (%d > %d)", n, maxList)
	}
	var v [4]byte
	binary.LittleEndian.PutUint32(v[:], uint32(n))
	b.Write(v[:])
	return nil
}

func putString(b *bytes.Buffer, s string) error {
	if len(s) == 0 {
		return fmt.Errorf("crs: empty string")
	}
	if len(s) > maxString {
		return fmt.Errorf("crs: string too long (%d bytes)", len(s))
	}
	if strings.IndexByte(s, 0) >= 0 {
		return fmt.Errorf("crs: string contains NUL")
	}
	var l [2]byte
	binary.LittleEndian.PutUint16(l[:], uint16(len(s)))
	b.Write(l[:])
	b.WriteString(s)
	return nil
}

func putStrings(b *bytes.Buffer, xs []string) error {
	for _, s := range xs {
		if err := putString(b, s); err != nil {
			return err
		}
	}
	return nil
}

// cidrRange parses "a.b.c.d/n" or "x::y/n" into the closed interval pair in
// network byte order (masked base, base with host bits set).
func cidrRange(c string) (start, end []byte, err error) {
	_, ipnet, err := net.ParseCIDR(c)
	if err != nil {
		return nil, nil, fmt.Errorf("crs: bad cidr %q", c)
	}
	start = []byte(ipnet.IP)
	mask := ipnet.Mask
	if len(start) == 0 || len(start) != len(mask) {
		return nil, nil, fmt.Errorf("crs: bad cidr %q", c)
	}
	end = make([]byte, len(start))
	for i := range start {
		end[i] = start[i] | ^mask[i]
	}
	return start, end, nil
}

// putCIDRData writes already-split interval pairs (no counts — the caller
// emits all seven counts up-front, matching the Python writer).
func putCIDRData(b *bytes.Buffer, v4, v6 [][]byte) error {
	var u [4]byte
	for i := 0; i < len(v4); i += 2 {
		binary.LittleEndian.PutUint32(u[:], binary.BigEndian.Uint32(v4[i]))
		b.Write(u[:])
		binary.LittleEndian.PutUint32(u[:], binary.BigEndian.Uint32(v4[i+1]))
		b.Write(u[:])
	}
	for i := 0; i < len(v6); i += 2 {
		b.Write(v6[i])
		b.Write(v6[i+1])
	}
	return nil
}

func putQTypeData(b *bytes.Buffer, qs []uint16) error {
	for _, q := range qs {
		var v [2]byte
		binary.LittleEndian.PutUint16(v[:], q)
		b.Write(v[:])
	}
	return nil
}

func writeRule(b *bytes.Buffer, r *Rule, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("crs: nesting too deep (>%d)", maxDepth)
	}
	logical := r.Mode == "and" || r.Mode == "or"
	if !logical && r.Mode != "" {
		return fmt.Errorf("crs: bad mode %q", r.Mode)
	}
	if logical {
		b.WriteByte(1)
		if r.Mode == "or" {
			b.WriteByte(1)
		} else {
			b.WriteByte(0)
		}
		b.WriteByte(flagsByte(r.Invert))
		b.WriteByte(0)
		if len(r.Children) == 0 {
			return fmt.Errorf("crs: logical rule needs 1..%d children", maxList)
		}
		if err := putCount(b, len(r.Children)); err != nil {
			return err
		}
		for i := range r.Children {
			if err := writeRule(b, &r.Children[i], depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	b.WriteByte(0)
	b.WriteByte(0) // mode: default rules carry 0
	b.WriteByte(flagsByte(r.Invert))
	b.WriteByte(0)

	// Canonical suffix order (must match the Python writer): plain suffixes
	// first, then sub-only suffixes, each list in input order — so a .crs
	// file re-emitted through the Python reader round-trips byte-for-byte.
	plain := make([]string, 0, len(r.DomainSuffix))
	dotted := make([]string, 0, len(r.DomainSuffix))
	for _, s := range r.DomainSuffix {
		if strings.HasPrefix(s, ".") {
			dotted = append(dotted, s)
		} else {
			plain = append(plain, s)
		}
	}
	suffixes := append(plain, dotted...)

	// CIDR split first: the v4/v6 counts go into the up-front count block.
	v4 := make([][]byte, 0, 2*len(r.IPCIDR))
	v6 := make([][]byte, 0, 2*len(r.IPCIDR))
	for _, c := range r.IPCIDR {
		start, end, err := cidrRange(c)
		if err != nil {
			return err
		}
		if len(start) == 4 {
			v4 = append(v4, start, end)
		} else {
			v6 = append(v6, start, end)
		}
	}

	// layout: seven u32 counts, then the five string lists, then the v4 /
	// v6 interval pairs, then the query types (docs/ruleset-format.md)
	if err := putCount(b, len(r.Domain)); err != nil {
		return err
	}
	if err := putCount(b, len(suffixes)); err != nil {
		return err
	}
	if err := putCount(b, len(r.DomainKeyword)); err != nil {
		return err
	}
	if err := putCount(b, len(r.DomainRegex)); err != nil {
		return err
	}
	if err := putCount(b, len(v4)/2); err != nil {
		return err
	}
	if err := putCount(b, len(v6)/2); err != nil {
		return err
	}
	if err := putCount(b, len(r.QueryType)); err != nil {
		return err
	}
	if err := putStrings(b, r.Domain); err != nil {
		return err
	}
	if err := putStrings(b, suffixes); err != nil {
		return err
	}
	if err := putStrings(b, r.DomainKeyword); err != nil {
		return err
	}
	if err := putStrings(b, r.DomainRegex); err != nil {
		return err
	}
	if err := putCIDRData(b, v4, v6); err != nil {
		return err
	}
	return putQTypeData(b, r.QueryType)
}
