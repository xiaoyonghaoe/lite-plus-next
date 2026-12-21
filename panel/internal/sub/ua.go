package sub

import (
	"net/http"
	"strings"
)

// Locked 8 subscription output targets (Spec Section 2.8).
const (
	TargetMihomo   = "mihomo"
	TargetClash    = "clash"
	TargetStash    = "stash"
	TargetLoon     = "loon"
	TargetSurge    = "surge"
	TargetSurgeMac = "surge-mac"
	TargetSingBox  = "sing-box"
	TargetV2Ray    = "v2ray"
	TargetLanding  = "landing"
)

// AllTargets lists all 8 pre-rendered proxy client targets.
var AllTargets = []string{
	TargetMihomo,
	TargetClash,
	TargetStash,
	TargetLoon,
	TargetSurge,
	TargetSurgeMac,
	TargetSingBox,
	TargetV2Ray,
}

// NormalizeTarget normalizes an explicit ?target= query value, returning ("", false) if unknown.
func NormalizeTarget(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "mihomo", "clash-meta", "clash.meta", "meta":
		return TargetMihomo, true
	case "clash":
		return TargetClash, true
	case "stash":
		return TargetStash, true
	case "loon":
		return TargetLoon, true
	case "surge":
		return TargetSurge, true
	case "surge-mac", "surgemac", "surge_mac":
		return TargetSurgeMac, true
	case "sing-box", "singbox":
		return TargetSingBox, true
	case "v2ray", "shadowrocket", "base64":
		return TargetV2Ray, true
	default:
		return "", false
	}
}

// DetectClientFromUA implements the exact locked 8-level UA priority chain (Spec Section 2.8.A):
// 1. loon
// 2. surge-mac
// 3. surge
// 4. stash
// 5. sing-box (sfa / sfi / sfm / karing / hiddify / nekobox)
// 6. v2ray (shadowrocket / v2rayn / v2rayng / happ / streisand / foxray / v2box)
// 7. mihomo (clash.meta / clash-verge / flclash / clashmi / nyanpasu / sparkle)
// 8. clash (clashx)
// Returns ("", false) if UA does not match any known proxy client.
func DetectClientFromUA(userAgent string) (string, bool) {
	ua := strings.ToLower(strings.TrimSpace(userAgent))
	if ua == "" {
		return "", false
	}

	// 1. Loon
	if strings.Contains(ua, "loon") {
		return TargetLoon, true
	}
	// 2. Surge Mac (must be checked BEFORE generic Surge!)
	if strings.Contains(ua, "surge mac") || strings.Contains(ua, "surge-mac") ||
		(strings.Contains(ua, "surge") && (strings.Contains(ua, "macos") || strings.Contains(ua, "mac os") || strings.Contains(ua, "darwin"))) {
		return TargetSurgeMac, true
	}
	// 3. Surge
	if strings.Contains(ua, "surge") {
		return TargetSurge, true
	}
	// 4. Stash
	if strings.Contains(ua, "stash") {
		return TargetStash, true
	}
	// 5. sing-box
	for _, kw := range []string{"sing-box", "singbox", "sfa", "sfi", "sfm", "karing", "hiddify", "nekobox"} {
		if strings.Contains(ua, kw) {
			return TargetSingBox, true
		}
	}
	// 6. v2ray
	for _, kw := range []string{"shadowrocket", "v2rayn", "v2rayng", "happ", "streisand", "foxray", "v2box", "v2ray"} {
		if strings.Contains(ua, kw) {
			return TargetV2Ray, true
		}
	}
	// 7. mihomo (must be checked BEFORE generic clash!)
	for _, kw := range []string{"mihomo", "clash.meta", "clash-meta", "clash-verge", "clashverge", "flclash", "clashmi", "nyanpasu", "sparkle"} {
		if strings.Contains(ua, kw) {
			return TargetMihomo, true
		}
	}
	// 8. clash
	for _, kw := range []string{"clashx", "clash"} {
		if strings.Contains(ua, kw) {
			return TargetClash, true
		}
	}

	return "", false
}

// ResolveRequestTarget determines the response target for an incoming HTTP subscription request:
// 1. Explicit ?target= override
// 2. 8-level proxy client UA detection
// 3. Browser Accept: text/html -> read-only landing page
// 4. Fallback -> v2ray (Base64)
func ResolveRequestTarget(r *http.Request) string {
	if q := strings.TrimSpace(r.URL.Query().Get("target")); q != "" {
		if norm, ok := NormalizeTarget(q); ok {
			return norm
		}
	}
	if uaTarget, ok := DetectClientFromUA(r.Header.Get("User-Agent")); ok {
		return uaTarget
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return TargetLanding
	}
	return TargetV2Ray
}
