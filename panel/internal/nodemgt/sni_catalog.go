package nodemgt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
)

const (
	// CatEaccSNIScriptURL is the upstream CatEacc/vps-linux-tuning REALITY SNI script.
	CatEaccSNIScriptURL = "https://raw.githubusercontent.com/CatEacc/vps-linux-tuning/main/scripts/sni-check.sh"
	// CatEaccSNIStatusURL is the upstream daily health-check markdown table fallback.
	CatEaccSNIStatusURL = "https://raw.githubusercontent.com/CatEacc/vps-linux-tuning/main/docs/SNI_STATUS.md"

	settingKeyRealitySNICatalog = "reality_sni_catalog_json"
	sniCatalogSyncInterval      = 24 * time.Hour
)

// RealitySNIItem represents a single curated REALITY target domain recommendation.
type RealitySNIItem struct {
	Domain string `json:"domain"`
	Desc   string `json:"desc"`
}

// RealitySNIGroup groups curated SNI domains by region (GLOBAL, US, JP, HK, SG, TW, KR, EU, GB, CA).
type RealitySNIGroup struct {
	Code  string           `json:"code"`
	Label string           `json:"label"`
	Items []RealitySNIItem `json:"items"`
}

// RealitySNICatalog is the persisted and API-served curated REALITY SNI catalog.
type RealitySNICatalog struct {
	SourceURL         string            `json:"source_url"`
	SyncedAt          string            `json:"synced_at,omitempty"`
	SyncIntervalHours int               `json:"sync_interval_hours"`
	FromRemote        bool              `json:"from_remote"`
	LastError         string            `json:"last_error,omitempty"`
	Groups            []RealitySNIGroup `json:"groups"`
}

var (
	rePyRegionHeader = regexp.MustCompile(`"([A-Z]{2})"\s*:\s*\(\s*"([^"]+)"`)
	rePyTupleItem    = regexp.MustCompile(`\(\s*"([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})"\s*,\s*"([^"]+)"\s*\)`)
	reMDHeading      = regexp.MustCompile(`^##\s+(.+?)\s*\(([A-Za-z]+)\)\s*$`)
	reMDTableRow     = regexp.MustCompile(`^\|\s*` + "`" + `([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})` + "`" + `\s*\|\s*([^|]+?)\s*\|\s*\*\*([A-Z]+)\*\*`)
	reValidHost      = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// DefaultRealitySNICatalog returns the embedded CatEacc/vps-linux-tuning 9-region + Global SNI pool
// used as an offline-safe baseline whenever GitHub is temporarily unreachable.
func DefaultRealitySNICatalog() RealitySNICatalog {
	return RealitySNICatalog{
		SourceURL:         CatEaccSNIScriptURL,
		SyncIntervalHours: int(sniCatalogSyncInterval / time.Hour),
		FromRemote:        false,
		Groups: []RealitySNIGroup{
			{
				Code:  "GLOBAL",
				Label: "全球通用",
				Items: []RealitySNIItem{
					{Domain: "www.kernel.org", Desc: "Linux 内核官网"},
					{Domain: "addons.mozilla.org", Desc: "Firefox 扩展商店"},
					{Domain: "www.python.org", Desc: "Python 官网"},
					{Domain: "www.openssl.org", Desc: "OpenSSL 加密库官网"},
					{Domain: "www.debian.org", Desc: "Debian Linux 官网"},
				},
			},
			{
				Code:  "US",
				Label: "美国 (US)",
				Items: []RealitySNIItem{
					{Domain: "www.ebay.com", Desc: "eBay 国际电商"},
					{Domain: "www.airbnb.com", Desc: "Airbnb 爱彼迎"},
					{Domain: "www.ups.com", Desc: "UPS 国际物流"},
					{Domain: "www.amd.com", Desc: "AMD 芯片官网"},
					{Domain: "www.harvard.edu", Desc: "哈佛大学官网"},
				},
			},
			{
				Code:  "JP",
				Label: "日本 (JP)",
				Items: []RealitySNIItem{
					{Domain: "www.sony.jp", Desc: "索尼日本官网"},
					{Domain: "www.nintendo.co.jp", Desc: "任天堂日本官网"},
					{Domain: "www.uniqlo.com", Desc: "优衣库官网"},
					{Domain: "www.asics.com", Desc: "亚瑟士官网"},
					{Domain: "www.rakuten.co.jp", Desc: "日本乐天官网"},
				},
			},
			{
				Code:  "HK",
				Label: "香港 (HK)",
				Items: []RealitySNIItem{
					{Domain: "www.mandarinoriental.com", Desc: "香港文华东方酒店"},
					{Domain: "www.k11musea.com", Desc: "香港 K11 MUSEA"},
					{Domain: "www.pacificplace.com.hk", Desc: "香港太古广场"},
					{Domain: "www.cathaypacific.com", Desc: "国泰航空官网"},
					{Domain: "www.cityu.edu.hk", Desc: "香港城市大学"},
				},
			},
			{
				Code:  "SG",
				Label: "新加坡 (SG)",
				Items: []RealitySNIItem{
					{Domain: "www.singaporeair.com", Desc: "新加坡航空官网"},
					{Domain: "www.marinabaysands.com", Desc: "新加坡滨海湾金沙"},
					{Domain: "www.visitsingapore.com", Desc: "新加坡旅游局"},
					{Domain: "www.capitaland.com", Desc: "凯德集团官网"},
					{Domain: "www.nus.edu.sg", Desc: "新加坡国立大学"},
				},
			},
			{
				Code:  "TW",
				Label: "台湾 (TW)",
				Items: []RealitySNIItem{
					{Domain: "www.msi.com", Desc: "微星国际官网"},
					{Domain: "www.gigabyte.com", Desc: "技嘉国际官网"},
					{Domain: "www.evaair.com", Desc: "台湾长荣航空"},
					{Domain: "www.acer.com", Desc: "宏碁国际官网"},
					{Domain: "www.benq.com", Desc: "明基国际官网"},
				},
			},
			{
				Code:  "KR",
				Label: "韩国 (KR)",
				Items: []RealitySNIItem{
					{Domain: "www.naver.com", Desc: "韩国 Naver 门户"},
					{Domain: "www.samsung.com", Desc: "三星国际官网"},
					{Domain: "www.koreanair.com", Desc: "大韩航空官网"},
					{Domain: "www.coupang.com", Desc: "韩国 Coupang 电商"},
					{Domain: "www.lg.com", Desc: "LG 国际官网"},
				},
			},
			{
				Code:  "EU",
				Label: "欧洲 (EU)",
				Items: []RealitySNIItem{
					{Domain: "www.bosch.com", Desc: "德国博世官网"},
					{Domain: "www.adidas.com", Desc: "德国阿迪达斯官网"},
					{Domain: "www.bmw.com", Desc: "宝马国际官网"},
					{Domain: "www.mercedes-benz.com", Desc: "梅赛德斯奔驰官网"},
					{Domain: "www.sap.com", Desc: "德国 SAP 官网"},
				},
			},
			{
				Code:  "GB",
				Label: "英国 (GB)",
				Items: []RealitySNIItem{
					{Domain: "www.virginatlantic.com", Desc: "英国维珍航空"},
					{Domain: "www.marksandspencer.com", Desc: "英国玛莎百货"},
					{Domain: "www.unilever.com", Desc: "英国联合利华"},
					{Domain: "www.arm.com", Desc: "英国 ARM 官网"},
					{Domain: "www.cam.ac.uk", Desc: "剑桥大学官网"},
				},
			},
			{
				Code:  "CA",
				Label: "加拿大 (CA)",
				Items: []RealitySNIItem{
					{Domain: "www.utoronto.ca", Desc: "多伦多大学官网"},
					{Domain: "www.aircanada.com", Desc: "加拿大航空官网"},
					{Domain: "www.uwo.ca", Desc: "加拿大韦仕敦大学"},
					{Domain: "www.ebay.com", Desc: "eBay 国际电商"},
					{Domain: "www.harvard.edu", Desc: "哈佛大学官网"},
				},
			},
		},
	}
}

// ParseCatEaccSNIScript extracts GLOBAL_POOL and REGIONAL entries from CatEacc/vps-linux-tuning scripts/sni-check.sh.
func ParseCatEaccSNIScript(raw string) []RealitySNIGroup {
	lines := strings.Split(raw, "\n")
	var groups []RealitySNIGroup
	curIdx := -1
	inGlobal := false
	inRegional := false

	addItem := func(domain, desc string) {
		if curIdx < 0 || curIdx >= len(groups) {
			return
		}
		d := strings.ToLower(strings.TrimSpace(domain))
		if !reValidHost.MatchString(d) {
			return
		}
		for _, existing := range groups[curIdx].Items {
			if existing.Domain == d {
				return
			}
		}
		groups[curIdx].Items = append(groups[curIdx].Items, RealitySNIItem{
			Domain: d,
			Desc:   strings.TrimSpace(desc),
		})
	}

	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "GLOBAL_POOL") && strings.Contains(trim, "[") {
			inGlobal = true
			inRegional = false
			groups = append(groups, RealitySNIGroup{Code: "GLOBAL", Label: "全球通用"})
			curIdx = len(groups) - 1
			continue
		}
		if strings.HasPrefix(trim, "REGIONAL") && (strings.Contains(trim, "{") || strings.Contains(trim, "[")) {
			inGlobal = false
			inRegional = true
			curIdx = -1
			continue
		}
		if inGlobal {
			if trim == "]" {
				inGlobal = false
				curIdx = -1
				continue
			}
			if m := rePyTupleItem.FindStringSubmatch(trim); len(m) == 3 {
				addItem(m[1], m[2])
			}
			continue
		}
		if inRegional {
			if trim == "}" {
				inRegional = false
				curIdx = -1
				continue
			}
			if m := rePyRegionHeader.FindStringSubmatch(trim); len(m) == 3 {
				code := strings.ToUpper(m[1])
				label := strings.TrimSpace(m[2])
				if !strings.Contains(label, code) {
					label = fmt.Sprintf("%s (%s)", label, code)
				}
				groups = append(groups, RealitySNIGroup{Code: code, Label: label})
				curIdx = len(groups) - 1
				continue
			}
			if m := rePyTupleItem.FindStringSubmatch(trim); len(m) == 3 {
				addItem(m[1], m[2])
			}
		}
	}

	out := make([]RealitySNIGroup, 0, len(groups))
	for _, g := range groups {
		if len(g.Items) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// ParseCatEaccSNIStatusMD parses PASS entries from CatEacc/vps-linux-tuning docs/SNI_STATUS.md as a fallback source.
func ParseCatEaccSNIStatusMD(raw string) []RealitySNIGroup {
	lines := strings.Split(raw, "\n")
	var groups []RealitySNIGroup
	curIdx := -1

	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if m := reMDHeading.FindStringSubmatch(trim); len(m) == 3 {
			code := strings.ToUpper(strings.TrimSpace(m[2]))
			if code == "GLOBAL" {
				groups = append(groups, RealitySNIGroup{Code: "GLOBAL", Label: "全球通用"})
			} else {
				groups = append(groups, RealitySNIGroup{Code: code, Label: fmt.Sprintf("%s (%s)", strings.TrimSpace(m[1]), code)})
			}
			curIdx = len(groups) - 1
			continue
		}
		if curIdx >= 0 {
			if m := reMDTableRow.FindStringSubmatch(trim); len(m) == 4 {
				if strings.ToUpper(strings.TrimSpace(m[3])) != "PASS" {
					continue
				}
				d := strings.ToLower(strings.TrimSpace(m[1]))
				if !reValidHost.MatchString(d) {
					continue
				}
				dup := false
				for _, ex := range groups[curIdx].Items {
					if ex.Domain == d {
						dup = true
						break
					}
				}
				if !dup {
					groups[curIdx].Items = append(groups[curIdx].Items, RealitySNIItem{
						Domain: d,
						Desc:   strings.TrimSpace(m[2]),
					})
				}
			}
		}
	}
	out := make([]RealitySNIGroup, 0, len(groups))
	for _, g := range groups {
		if len(g.Items) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// GetRealitySNICatalog loads the persisted SNI catalog from system_settings or returns the embedded baseline.
func (s *Service) GetRealitySNICatalog(ctx context.Context) RealitySNICatalog {
	def := DefaultRealitySNICatalog()
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyRealitySNICatalog).Scan(&raw)
	if err != nil || strings.TrimSpace(raw) == "" {
		return def
	}
	var cat RealitySNICatalog
	if err := json.Unmarshal([]byte(raw), &cat); err != nil || len(cat.Groups) == 0 {
		return def
	}
	if cat.SyncIntervalHours <= 0 {
		cat.SyncIntervalHours = int(sniCatalogSyncInterval / time.Hour)
	}
	if cat.SourceURL == "" {
		cat.SourceURL = CatEaccSNIScriptURL
	}
	return cat
}

// RefreshRealitySNICatalog fetches the latest CatEacc SNI pool from GitHub (scripts/sni-check.sh,
// falling back to docs/SNI_STATUS.md) and persists it in system_settings.
func (s *Service) RefreshRealitySNICatalog(ctx context.Context) (RealitySNICatalog, error) {
	return s.refreshRealitySNICatalogFromURLs(ctx, CatEaccSNIScriptURL, CatEaccSNIStatusURL)
}

func (s *Service) refreshRealitySNICatalogFromURLs(ctx context.Context, scriptURL, statusURL string) (RealitySNICatalog, error) {
	httpClient := &http.Client{Timeout: 12 * time.Second}
	fetchBody := func(targetURL string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "Lite-Plus-Next/2.0 (SNI-Catalog-Sync)")
		resp, err := httpClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	var groups []RealitySNIGroup
	usedURL := scriptURL
	var lastErr error

	if raw, err := fetchBody(scriptURL); err == nil {
		groups = ParseCatEaccSNIScript(raw)
		if len(groups) == 0 {
			lastErr = fmt.Errorf("no SNI groups parsed from %s", scriptURL)
		}
	} else {
		lastErr = err
	}

	if len(groups) == 0 && statusURL != "" {
		if raw, err := fetchBody(statusURL); err == nil {
			groups = ParseCatEaccSNIStatusMD(raw)
			if len(groups) > 0 {
				usedURL = statusURL
				lastErr = nil
			}
		} else if lastErr == nil {
			lastErr = err
		}
	}

	nowStr := db.FormatUTC(s.now())
	if len(groups) == 0 {
		existing := s.GetRealitySNICatalog(ctx)
		if lastErr != nil {
			existing.LastError = lastErr.Error()
		}
		s.saveRealitySNICatalog(ctx, existing, nowStr)
		return existing, lastErr
	}

	cat := RealitySNICatalog{
		SourceURL:         usedURL,
		SyncedAt:          nowStr,
		SyncIntervalHours: int(sniCatalogSyncInterval / time.Hour),
		FromRemote:        true,
		Groups:            groups,
	}
	s.saveRealitySNICatalog(ctx, cat, nowStr)
	return cat, nil
}

func (s *Service) saveRealitySNICatalog(ctx context.Context, cat RealitySNICatalog, nowStr string) {
	b, err := json.Marshal(cat)
	if err != nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO system_settings(key, value, updated_at)
		VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, settingKeyRealitySNICatalog, string(b), nowStr)
}

// StartSNICatalogScheduler syncs the CatEacc REALITY SNI catalog once on startup (if stale/missing)
// and then refreshes automatically every 24 hours.
func (s *Service) StartSNICatalogScheduler(ctx context.Context) {
	go func() {
		// Initial check 5s after boot so startup is never slowed down.
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}

		cur := s.GetRealitySNICatalog(ctx)
		needInitial := !cur.FromRemote || cur.SyncedAt == ""
		if !needInitial {
			if t, err := time.Parse(time.RFC3339Nano, cur.SyncedAt); err == nil {
				if time.Since(t) >= sniCatalogSyncInterval {
					needInitial = true
				}
			}
		}
		if needInitial {
			syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_, _ = s.RefreshRealitySNICatalog(syncCtx)
			cancel()
		}

		ticker := time.NewTicker(sniCatalogSyncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				_, _ = s.RefreshRealitySNICatalog(syncCtx)
				cancel()
			}
		}
	}()
}
