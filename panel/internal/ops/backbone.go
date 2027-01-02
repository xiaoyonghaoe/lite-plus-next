package ops

import (
	"cmp"
	"slices"
	"strings"
	"unicode"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// Network role classification constants for traceroute hops.
const (
	NetworkRoleTier1      = "tier1"
	NetworkRoleTransit    = "transit"
	NetworkRoleIX         = "ix"
	NetworkRoleCDN        = "cdn"
	NetworkRoleCNBackbone = "cn_backbone"
	NetworkRoleCNProv     = "cn_prov"
	NetworkRoleUnknown    = "unknown"
)

const (
	maxPTRRunes     = 128
	maxPTRFQDNBytes = 253
)

type backboneRule struct {
	label       string
	role        string
	asns        []string
	ptrSuffixes []string
	orgPhrases  []string
	orgTokens   []string
}

var backboneRules = []backboneRule{
	// China 3-carrier backbone & provincial networks (reusing existing route terms).
	{label: "CN2", role: NetworkRoleCNBackbone, asns: []string{"AS4809"}},
	{label: "163", role: NetworkRoleCNBackbone, asns: []string{"AS4134"}},
	{label: "9929", role: NetworkRoleCNBackbone, asns: []string{"AS9929"}},
	{label: "10099", role: NetworkRoleCNBackbone, asns: []string{"AS10099"}},
	{label: "4837", role: NetworkRoleCNBackbone, asns: []string{"AS4837"}},
	{label: "CMIN2", role: NetworkRoleCNBackbone, asns: []string{"AS58807"}},
	{label: "CMI", role: NetworkRoleCNBackbone, asns: []string{"AS58453"}},
	{label: "CMNET", role: NetworkRoleCNBackbone, asns: []string{"AS9808"}},
	{label: "telecom_prov", role: NetworkRoleCNProv, asns: []string{"AS4847", "AS4812"}},
	{label: "unicom_prov", role: NetworkRoleCNProv, asns: []string{"AS4808"}},
	{label: "mobile_prov", role: NetworkRoleCNProv, asns: []string{"AS56048"}},

	// International Tier-1, transit, CDN, and IXP networks.
	{
		label:       "GSL",
		role:        NetworkRoleTier1,
		asns:        []string{"AS137409"},
		ptrSuffixes: []string{"gslnetworks.com"},
		orgPhrases:  []string{"GLOBAL SECURE LAYER", "GSLNETWORKS", "GSL NETWORKS"},
	},
	{
		label:       "NTT",
		role:        NetworkRoleTier1,
		asns:        []string{"AS2914"},
		ptrSuffixes: []string{"gin.ntt.net"},
		orgPhrases:  []string{"NTT-LTD-2914", "NTT COMMUNICATIONS", "NTT-COMMUNICATIONS", "NTT AMERICA", "NTT-AMERICA", "NTT-GIN", "NTT LTD"},
	},
	{
		label:       "Arelion",
		role:        NetworkRoleTier1,
		asns:        []string{"AS1299"},
		ptrSuffixes: []string{"arelion.com", "telia.net"},
		orgPhrases:  []string{"TELIA CARRIER", "TELIANET", "TWELVE99"},
		orgTokens:   []string{"ARELION"},
	},
	{
		label:       "Lumen",
		role:        NetworkRoleTier1,
		asns:        []string{"AS3356"},
		ptrSuffixes: []string{"level3.net", "lumen.com"},
		orgPhrases:  []string{"LEVEL 3", "CENTURYLINK"},
		orgTokens:   []string{"LUMEN", "LEVEL3"},
	},
	{
		label:       "Cogent",
		role:        NetworkRoleTier1,
		asns:        []string{"AS174"},
		ptrSuffixes: []string{"cogentco.com"},
		orgPhrases:  []string{"COGENT COMMUNICATIONS", "COGENTCO"},
		orgTokens:   []string{"COGENT"},
	},
	{
		label:       "GTT",
		role:        NetworkRoleTier1,
		asns:        []string{"AS3257"},
		ptrSuffixes: []string{"gtt.net"},
		orgPhrases:  []string{"GTT COMMUNICATIONS", "GTT-BACKBONE", "GTT.NET"},
		orgTokens:   []string{"GTT"},
	},
	{
		label:       "PCCW",
		role:        NetworkRoleTier1,
		asns:        []string{"AS3491"},
		ptrSuffixes: []string{"pccwglobal.com", "btnaccess.net"},
		orgPhrases:  []string{"PCCW GLOBAL", "PCCWGLOBAL", "BTNACCESS"},
		orgTokens:   []string{"PCCW"},
	},
	{
		label:       "HE",
		role:        NetworkRoleTier1,
		asns:        []string{"AS6939"},
		ptrSuffixes: []string{"he.net"},
		orgPhrases:  []string{"HURRICANE ELECTRIC", "HE.NET", "HE-NET"},
	},
	{
		label:       "TATA",
		role:        NetworkRoleTier1,
		asns:        []string{"AS6453"},
		ptrSuffixes: []string{"as6453.net", "tatacommunications.com"},
		orgPhrases:  []string{"TATA COMMUNICATIONS", "TATACOMMUNICATIONS", "TATA-COMM"},
	},
	{
		label:       "Zayo",
		role:        NetworkRoleTier1,
		asns:        []string{"AS6461"},
		ptrSuffixes: []string{"zayo.com"},
		orgTokens:   []string{"ZAYO", "ABOVENET"},
	},
	{
		label:       "RETN",
		role:        NetworkRoleTransit,
		asns:        []string{"AS9002"},
		ptrSuffixes: []string{"retn.net"},
		orgPhrases:  []string{"RETN LIMITED", "RETN.NET"},
		orgTokens:   []string{"RETN"},
	},
	{
		label:       "Sparkle",
		role:        NetworkRoleTier1,
		asns:        []string{"AS6762"},
		ptrSuffixes: []string{"seabone.net"},
		orgPhrases:  []string{"TELECOM ITALIA SPARKLE", "SEABONE", "SPARKLE S.P.A"},
	},
	{
		label:       "SoftBank",
		role:        NetworkRoleTransit,
		asns:        []string{"AS17676"},
		ptrSuffixes: []string{"bbtec.net"},
		orgPhrases:  []string{"SOFTBANK CORP", "SOFTBANK BB"},
		orgTokens:   []string{"BBTEC"},
	},
	{
		label:       "IIJ",
		role:        NetworkRoleTransit,
		asns:        []string{"AS2497"},
		ptrSuffixes: []string{"iij.ad.jp"},
		orgPhrases:  []string{"INTERNET INITIATIVE JAPAN", "IIJ.AD.JP"},
		orgTokens:   []string{"IIJ"},
	},
	{
		label:       "KDDI",
		role:        NetworkRoleTransit,
		asns:        []string{"AS2516"},
		ptrSuffixes: []string{"dion.ne.jp", "kddi.ne.jp"},
		orgPhrases:  []string{"KDDI CORPORATION", "KDDI.NE.JP"},
		orgTokens:   []string{"KDDI"},
	},
	{
		label:       "Cloudflare",
		role:        NetworkRoleCDN,
		asns:        []string{"AS13335"},
		ptrSuffixes: []string{"cloudflare.com"},
		orgPhrases:  []string{"CLOUDFLARENET"},
		orgTokens:   []string{"CLOUDFLARE"},
	},
	{
		label:       "CDN77",
		role:        NetworkRoleCDN,
		asns:        []string{"AS60068"},
		ptrSuffixes: []string{"datapacket.com", "cdn77.com"},
		orgPhrases:  []string{"CDN77", "DATAPACKET", "DATACAMP LIMITED", "DATACAMP LTD"},
	},
	{
		label:       "Equinix-IX",
		role:        NetworkRoleIX,
		ptrSuffixes: []string{"ix.equinix.com", "ix.equinix.net"},
		orgPhrases:  []string{"EQUINIX-IX", "EQUINIX IX", "EQUINIX INTERNET EXCHANGE"},
	},
}

var backboneByASN = func() map[string]backboneRule {
	m := make(map[string]backboneRule, 32)
	for _, r := range backboneRules {
		for _, a := range r.asns {
			m[a] = r
		}
	}
	return m
}()

// normalizePTRForMatch trims surrounding whitespace and trailing dots, rejects control
// characters, embedded whitespace, and names exceeding the 253-byte DNS FQDN limit.
// It does NOT truncate to maxPTRRunes so callers cannot spoof backbone suffixes via truncation.
func normalizePTRForMatch(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimRight(s, ".")
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxPTRFQDNBytes {
		return ""
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ""
		}
	}
	return s
}

// cleanPTR normalizes raw and truncates the display value to maxPTRRunes.
func cleanPTR(raw string) string {
	s := normalizePTRForMatch(raw)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) > maxPTRRunes {
		s = strings.TrimRight(strings.TrimSpace(string(runes[:maxPTRRunes])), ".")
	}
	return s
}

func hasDomainSuffix(host, suffix string) bool {
	if host == "" || suffix == "" {
		return false
	}
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// IdentifyBackbone resolves a normalized backbone label and network role for a traceroute hop.
// Priority: explicit ASN > strict domain-boundary PTR > Org keyword phrases/tokens.
// Returns ("", "unknown") when nothing matches.
func IdentifyBackbone(asn, org, ptr string) (label, role string) {
	// 1. Explicit ASN match (highest priority).
	if norm := normalizeASN(asn); norm != "" {
		if r, ok := backboneByASN[norm]; ok {
			return r.label, r.role
		}
	}

	// 2. Strict domain-boundary PTR match against the untruncated normalized FQDN.
	host := strings.ToLower(normalizePTRForMatch(ptr))
	if host != "" {
		for _, r := range backboneRules {
			for _, suffix := range r.ptrSuffixes {
				if hasDomainSuffix(host, suffix) {
					return r.label, r.role
				}
			}
		}
	}

	// 3. Org fallback match (only when ASN and PTR both miss).
	upperOrg := strings.ToUpper(strings.TrimSpace(org))
	if upperOrg != "" {
		for _, r := range backboneRules {
			for _, phrase := range r.orgPhrases {
				if strings.Contains(upperOrg, phrase) {
					return r.label, r.role
				}
			}
			for _, tok := range r.orgTokens {
				if hasStandaloneToken(upperOrg, tok) {
					return r.label, r.role
				}
			}
		}
	}

	return "", NetworkRoleUnknown
}

// ExtractTransitPath returns the ordered sequence of non-empty, non-unknown backbone labels
// across hops sorted by positive TTL ascending (TTL <= 0 placed last).
// Only adjacent duplicates are collapsed so real A -> B -> A routing loops are preserved.
func ExtractTransitPath(hops []wsproto.TracerouteHop) []string {
	if len(hops) == 0 {
		return nil
	}
	ordered := make([]wsproto.TracerouteHop, len(hops))
	copy(ordered, hops)
	slices.SortStableFunc(ordered, func(a, b wsproto.TracerouteHop) int {
		aPos := a.TTL > 0
		bPos := b.TTL > 0
		if aPos != bPos {
			if aPos {
				return -1
			}
			return 1
		}
		if aPos {
			return cmp.Compare(a.TTL, b.TTL)
		}
		return 0
	})

	var path []string
	for _, h := range ordered {
		lbl := strings.TrimSpace(h.Backbone)
		if lbl == "" || strings.EqualFold(lbl, NetworkRoleUnknown) {
			continue
		}
		if len(path) > 0 && path[len(path)-1] == lbl {
			continue
		}
		path = append(path, lbl)
	}
	return path
}
