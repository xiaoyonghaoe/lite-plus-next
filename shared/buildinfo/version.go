package buildinfo

import (
	"strconv"
	"strings"
)

// Version and Commit may be injected at build time via:
// -ldflags "-X github.com/lite-plus/lite-plus-next/shared/buildinfo.Version=v3.2.0 -X github.com/lite-plus/lite-plus-next/shared/buildinfo.Commit=abc1234"
var (
	Version = "3.0.0"
	Commit  = ""
)

// NormalizeVersion strips leading/trailing whitespace and any leading "v" prefix.
func NormalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return strings.TrimSpace(v)
}

// TagVersion returns a canonical "v"-prefixed release tag (e.g. "v3.2.0"), or "" if empty.
func TagVersion(v string) string {
	norm := NormalizeVersion(v)
	if norm == "" {
		return ""
	}
	return "v" + norm
}

// CompareVersions compares two semver-like version strings (e.g. "v3.1.0" vs "3.2.0").
// Returns -1 if a < b, 0 if equal, +1 if a > b.
func CompareVersions(a, b string) int {
	na := NormalizeVersion(a)
	nb := NormalizeVersion(b)
	if na == nb {
		return 0
	}
	aBase, aPre, _ := strings.Cut(na, "-")
	bBase, bPre, _ := strings.Cut(nb, "-")

	aParts := strings.Split(aBase, ".")
	bParts := strings.Split(bBase, ".")
	maxLen := len(aParts)
	if len(bParts) > maxLen {
		maxLen = len(bParts)
	}
	for i := 0; i < maxLen; i++ {
		var ai, bi int
		if i < len(aParts) {
			ai, _ = strconv.Atoi(aParts[i])
		}
		if i < len(bParts) {
			bi, _ = strconv.Atoi(bParts[i])
		}
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
	}
	// Release > prerelease (e.g. 3.2.0 > 3.2.0-rc1)
	if aPre == "" && bPre != "" {
		return 1
	}
	if aPre != "" && bPre == "" {
		return -1
	}
	if aPre < bPre {
		return -1
	}
	if aPre > bPre {
		return 1
	}
	return 0
}
