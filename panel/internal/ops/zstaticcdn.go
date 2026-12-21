package ops

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// ZStaticNode represents one endpoint in the built-in 31-province × 3-carrier × dual-stack catalog.
type ZStaticNode struct {
	ProvinceCode string   `json:"province_code"`
	ProvinceName string   `json:"province_name"`
	Carrier      string   `json:"carrier"`      // ct | cu | cm
	CarrierName  string   `json:"carrier_name"` // 电信 | 联通 | 移动
	ISP          string   `json:"isp"`          // telecom | unicom | mobile
	IPVersion    int      `json:"ip_version"`   // 4 | 6
	Host         string   `json:"host"`
	Target       string   `json:"target"`       // <host>:80
	DefaultMode  string   `json:"default_mode"` // tcping
	DisplayName  string   `json:"display_name"` // e.g. 北京电信
	Aliases      []string `json:"aliases,omitempty"`
}

type zstaticProvince struct {
	code    string
	name    string
	pinyin  string
	aliases []string
}

// All 31 mainland China provinces / municipalities / autonomous regions.
var zstaticProvinces = []zstaticProvince{
	{code: "bj", name: "北京", pinyin: "beijing", aliases: []string{"bj", "北京", "北京市"}},
	{code: "tj", name: "天津", pinyin: "tianjin", aliases: []string{"tj", "天津", "天津市"}},
	{code: "he", name: "河北", pinyin: "hebei", aliases: []string{"he", "hb", "河北", "石家庄", "唐山", "保定"}},
	{code: "sx", name: "山西", pinyin: "shanxi", aliases: []string{"sx", "山西", "太原", "大同"}},
	{code: "nm", name: "内蒙古", pinyin: "neimenggu", aliases: []string{"nm", "nmg", "内蒙古", "呼和浩特", "包头"}},
	{code: "ln", name: "辽宁", pinyin: "liaoning", aliases: []string{"ln", "辽宁", "沈阳", "大连"}},
	{code: "jl", name: "吉林", pinyin: "jilin", aliases: []string{"jl", "吉林", "长春"}},
	{code: "hl", name: "黑龙江", pinyin: "heilongjiang", aliases: []string{"hl", "hlj", "黑龙江", "哈尔滨", "大庆"}},
	{code: "sh", name: "上海", pinyin: "shanghai", aliases: []string{"sh", "上海", "上海市", "魔都"}},
	{code: "js", name: "江苏", pinyin: "jiangsu", aliases: []string{"js", "江苏", "南京", "苏州", "无锡", "常州", "镇江", "扬州", "徐州"}},
	{code: "zj", name: "浙江", pinyin: "zhejiang", aliases: []string{"zj", "浙江", "杭州", "宁波", "温州", "嘉兴", "绍兴", "金华"}},
	{code: "ah", name: "安徽", pinyin: "anhui", aliases: []string{"ah", "安徽", "合肥", "芜湖"}},
	{code: "fj", name: "福建", pinyin: "fujian", aliases: []string{"fj", "福建", "福州", "厦门", "泉州"}},
	{code: "jx", name: "江西", pinyin: "jiangxi", aliases: []string{"jx", "江西", "南昌", "赣州"}},
	{code: "sd", name: "山东", pinyin: "shandong", aliases: []string{"sd", "山东", "济南", "青岛", "烟台", "潍坊"}},
	{code: "ha", name: "河南", pinyin: "henan", aliases: []string{"ha", "hn", "河南", "郑州", "洛阳"}},
	{code: "hb", name: "湖北", pinyin: "hubei", aliases: []string{"hb", "湖北", "武汉", "宜昌"}},
	{code: "hn", name: "湖南", pinyin: "hunan", aliases: []string{"hn", "湖南", "长沙", "株洲"}},
	{code: "gd", name: "广东", pinyin: "guangdong", aliases: []string{"gd", "广东", "广州", "深圳", "东莞", "佛山", "珠海", "惠州", "中山"}},
	{code: "gx", name: "广西", pinyin: "guangxi", aliases: []string{"gx", "广西", "南宁", "桂林", "柳州"}},
	{code: "hi", name: "海南", pinyin: "hainan", aliases: []string{"hi", "hn", "海南", "海口", "三亚"}},
	{code: "cq", name: "重庆", pinyin: "chongqing", aliases: []string{"cq", "重庆", "重庆市"}},
	{code: "sc", name: "四川", pinyin: "sichuan", aliases: []string{"sc", "四川", "成都", "绵阳"}},
	{code: "gz", name: "贵州", pinyin: "guizhou", aliases: []string{"gz", "贵州", "贵阳", "遵义"}},
	{code: "yn", name: "云南", pinyin: "yunnan", aliases: []string{"yn", "云南", "昆明"}},
	{code: "xz", name: "西藏", pinyin: "xizang", aliases: []string{"xz", "西藏", "拉萨"}},
	{code: "sn", name: "陕西", pinyin: "shaanxi", aliases: []string{"sn", "sx", "陕西", "西安", "咸阳"}},
	{code: "gs", name: "甘肃", pinyin: "gansu", aliases: []string{"gs", "甘肃", "兰州"}},
	{code: "qh", name: "青海", pinyin: "qinghai", aliases: []string{"qh", "青海", "西宁"}},
	{code: "nx", name: "宁夏", pinyin: "ningxia", aliases: []string{"nx", "宁夏", "银川"}},
	{code: "xj", name: "新疆", pinyin: "xinjiang", aliases: []string{"xj", "新疆", "乌鲁木齐"}},
}

type zstaticCarrier struct {
	code    string
	name    string
	isp     string
	aliases []string
}

var zstaticCarriers = []zstaticCarrier{
	{code: "ct", name: "电信", isp: "telecom", aliases: []string{"ct", "dx", "dianxin", "telecom", "电信", "中国电信"}},
	{code: "cu", name: "联通", isp: "unicom", aliases: []string{"cu", "lt", "liantong", "unicom", "联通", "中国联通"}},
	{code: "cm", name: "移动", isp: "mobile", aliases: []string{"cm", "yd", "yidong", "mobile", "移动", "中国移动"}},
}

var zstaticCatalog []ZStaticNode

func init() {
	zstaticCatalog = buildZStaticCatalog()
}

func buildZStaticCatalog() []ZStaticNode {
	out := make([]ZStaticNode, 0, len(zstaticProvinces)*len(zstaticCarriers)*2)
	for _, p := range zstaticProvinces {
		for _, c := range zstaticCarriers {
			for _, ipVer := range []int{4, 6} {
				stack := fmt.Sprintf("v%d", ipVer)
				host := fmt.Sprintf("%s-%s-%s.ip.zstaticcdn.com", p.code, c.code, stack)
				display := p.name + c.name
				if ipVer == 6 {
					display += " (IPv6)"
				}
				aliases := append([]string(nil), p.aliases...)
				aliases = append(aliases, p.pinyin, p.code+c.code, p.code+c.aliases[1], p.name+c.name)
				out = append(out, ZStaticNode{
					ProvinceCode: p.code,
					ProvinceName: p.name,
					Carrier:      c.code,
					CarrierName:  c.name,
					ISP:          c.isp,
					IPVersion:    ipVer,
					Host:         host,
					Target:       host + ":80",
					DefaultMode:  "tcping",
					DisplayName:  display,
					Aliases:      aliases,
				})
			}
		}
	}
	return out
}

// AllZStaticCDNNodes returns the complete 31-province × 3-carrier × dual-stack (186-entry) catalog.
func AllZStaticCDNNodes() []ZStaticNode {
	cp := make([]ZStaticNode, len(zstaticCatalog))
	copy(cp, zstaticCatalog)
	return cp
}

// SearchZStaticCDN performs fuzzy Chinese province/city alias, carrier, and pinyin-initial search.
// Example: "北京电信" -> bj-ct-v4.ip.zstaticcdn.com:80 (+ v6), "深圳移动" -> gd-cm-v4/v6, "bjdx" -> bj-ct-v4/v6.
func SearchZStaticCDN(query string, ipVersion int, carrierFilter string) []ZStaticNode {
	q := strings.ToLower(strings.TrimSpace(query))
	cFilter := strings.ToLower(strings.TrimSpace(carrierFilter))

	type scored struct {
		node  ZStaticNode
		score int
	}
	matches := make([]scored, 0)

	for _, n := range zstaticCatalog {
		if ipVersion == 4 && n.IPVersion != 4 {
			continue
		}
		if ipVersion == 6 && n.IPVersion != 6 {
			continue
		}
		if cFilter != "" && n.Carrier != cFilter && n.ISP != cFilter {
			continue
		}
		if q == "" {
			matches = append(matches, scored{node: n, score: 1})
			continue
		}
		sc := scoreZStaticNode(n, q)
		if sc > 0 {
			matches = append(matches, scored{node: n, score: sc})
		}
	}

	// Sort higher score first, preferring IPv4 before IPv6 on ties.
	for i := 0; i < len(matches); i++ {
		for j := i + 1; j < len(matches); j++ {
			if matches[j].score > matches[i].score ||
				(matches[j].score == matches[i].score && matches[j].node.IPVersion < matches[i].node.IPVersion) {
				matches[i], matches[j] = matches[j], matches[i]
			}
		}
	}

	out := make([]ZStaticNode, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.node)
	}
	return out
}

func scoreZStaticNode(n ZStaticNode, q string) int {
	// Direct host/target match
	if strings.Contains(strings.ToLower(n.Target), q) {
		return 100
	}
	// Combined province+carrier exact match (e.g. "北京电信", "bjct", "bjdx")
	if strings.EqualFold(n.ProvinceName+n.CarrierName, q) {
		if n.IPVersion == 4 {
			return 120
		}
		return 110
	}

	// Detect optional ipVersion hint in query ("v6"/"ipv6" vs "v4"/"ipv4")
	wantV6 := strings.Contains(q, "v6") || strings.Contains(q, "ipv6")
	wantV4 := strings.Contains(q, "v4") || strings.Contains(q, "ipv4")
	if wantV6 && n.IPVersion != 6 {
		return 0
	}
	if wantV4 && n.IPVersion != 4 {
		return 0
	}
	cleanQ := strings.NewReplacer("ipv6", "", "ipv4", "", "v6", "", "v4", "", "-", " ", "_", " ").Replace(q)
	cleanQ = strings.TrimSpace(cleanQ)
	if cleanQ == "" {
		return 50
	}

	// Build searchable strings for province and carrier.
	provMatched := false
	carrierMatched := false
	provMatchedTerm := ""
	carrierMatchedTerm := ""

	for _, p := range zstaticProvinces {
		if p.code != n.ProvinceCode {
			continue
		}
		for _, a := range append(p.aliases, p.pinyin) {
			la := strings.ToLower(a)
			if strings.Contains(cleanQ, la) || strings.Contains(la, cleanQ) {
				provMatched = true
				if len(la) > len(provMatchedTerm) && strings.Contains(cleanQ, la) {
					provMatchedTerm = la
				}
			}
		}
		break
	}

	for _, c := range zstaticCarriers {
		if c.code != n.Carrier {
			continue
		}
		for _, a := range c.aliases {
			la := strings.ToLower(a)
			if strings.Contains(cleanQ, la) {
				carrierMatched = true
				if len(la) > len(carrierMatchedTerm) {
					carrierMatchedTerm = la
				}
			}
		}
		break
	}

	// Check if query mentions a DIFFERENT carrier explicitly — if so, exclude this node.
	for _, c := range zstaticCarriers {
		if c.code == n.Carrier {
			continue
		}
		for _, a := range c.aliases {
			la := strings.ToLower(a)
			if len(la) >= 2 && strings.Contains(cleanQ, la) && !carrierMatched {
				// Avoid false exclusion on 2-letter province codes like "ct"/"cu"/"cm".
				if la != n.ProvinceCode {
					return 0
				}
			}
		}
	}

	// Compact pinyin initials like "bjdx", "shlt", "gdyd", "bjct", "gzdx"
	if provMatched && carrierMatched {
		return 100
	}
	if provMatched && carrierMatchedTerm == "" {
		// Ensure there isn't an unmatched token that belongs to another province.
		rem := strings.TrimSpace(strings.ReplaceAll(cleanQ, provMatchedTerm, ""))
		if rem == "" || strings.Contains(strings.ToLower(n.ProvinceName), cleanQ) {
			return 70
		}
	}
	if carrierMatched && provMatchedTerm == "" {
		rem := strings.TrimSpace(strings.ReplaceAll(cleanQ, carrierMatchedTerm, ""))
		if rem == "" {
			return 60
		}
	}
	return 0
}

func (s *Service) handleSearchZStaticCDN(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ipVer, _ := strconv.Atoi(q.Get("ip_version"))
	if ipVer != 0 && ipVer != 4 && ipVer != 6 {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "ip_version must be 4 or 6").WithField("ip_version"))
		return
	}
	items := SearchZStaticCDN(q.Get("q"), ipVer, q.Get("carrier"))
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"total": len(items),
		"items": items,
	})
}
