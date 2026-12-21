// crs_from.go — sing-box option types -> celerity CRS (fork-only adapter)
package main

import (
	"os"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/systemhelper-arm64/celerity-geosite/crs"
	E "github.com/sagernet/sing/common/exceptions"
)

func toCRS(rules []option.HeadlessRule) ([]crs.Rule, error) {
	out := make([]crs.Rule, 0, len(rules))
	for _, r := range rules {
		var cr crs.Rule
		switch r.Type {
		case C.RuleTypeDefault:
			d := r.DefaultOptions
			if len(d.Network) > 0 || len(d.Port) > 0 || len(d.PortRange) > 0 ||
				len(d.SourceIPCIDR) > 0 || len(d.SourcePort) > 0 ||
				len(d.SourcePortRange) > 0 ||
				len(d.ProcessName) > 0 || len(d.ProcessPath) > 0 ||
				len(d.PackageName) > 0 || len(d.AdGuardDomain) > 0 ||
				len(d.WIFISSID) > 0 || len(d.WIFIBSSID) > 0 ||
				d.DomainMatcher != nil || d.SourceIPSet != nil ||
				d.IPSet != nil || d.AdGuardDomainMatcher != nil {
				return nil, E.New("unsupported condition in rule-set source")
			}
			cr = crs.Rule{
				Domain:        d.Domain,
				DomainSuffix:  d.DomainSuffix,
				DomainKeyword: d.DomainKeyword,
				DomainRegex:   d.DomainRegex,
				IPCIDR:        []string(d.IPCIDR),
			}
			for _, q := range d.QueryType {
				cr.QueryType = append(cr.QueryType, uint16(q))
			}
		case C.RuleTypeLogical:
			cr.Mode = r.LogicalOptions.Mode
			cr.Invert = r.LogicalOptions.Invert
			children, err := toCRS(r.LogicalOptions.Rules)
			if err != nil {
				return nil, err
			}
			cr.Children = children
		default:
			return nil, E.New("unknown rule type")
		}
		out = append(out, cr)
	}
	return out, nil
}

func writeCRS(path string, rs option.PlainRuleSet) error {
	rules, err := toCRS(rs.Rules)
	if err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	err = crs.Write(f, rules)
	f.Close()
	return err
}
