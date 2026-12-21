/**
 * Built-in zstaticcdn.com 31 provinces/municipalities × 3 carriers (ct/cu/cm) × dual-stack (v4/v6)
 * Chinese / city alias / pinyin search library (Spec Section 4.4).
 *
 * Example: typing "北京电信" suggests `bj-ct-v4.ip.zstaticcdn.com:80` with recommended mode `tcping`.
 */

export type CarrierCode = 'ct' | 'cu' | 'cm';
export type IpStackVer = 'v4' | 'v6';

export interface ZstaticProvinceDef {
  code: string;
  name: string;
  aliases: readonly string[];
  pinyin: string;
}

export interface ZstaticTargetSuggestion {
  key: string;
  label: string;
  provinceCode: string;
  provinceName: string;
  carrier: CarrierCode;
  carrierName: string;
  isp: 'telecom' | 'unicom' | 'mobile';
  ipVersion: 4 | 6;
  host: string;
  target: string; // host:80
  recommendedMode: 'tcping';
}

export const ZSTATIC_PROVINCES: readonly ZstaticProvinceDef[] = [
  { code: 'bj', name: '北京', aliases: ['北京市', '京'], pinyin: 'beijing bj' },
  { code: 'tj', name: '天津', aliases: ['天津市', '津'], pinyin: 'tianjin tj' },
  { code: 'he', name: '河北', aliases: ['石家庄', '保定', '唐山'], pinyin: 'hebei hb sjz' },
  { code: 'sx', name: '山西', aliases: ['太原'], pinyin: 'shanxi sx ty' },
  { code: 'nm', name: '内蒙古', aliases: ['呼和浩特', '内蒙'], pinyin: 'neimenggu nm hhht' },
  { code: 'ln', name: '辽宁', aliases: ['沈阳', '大连'], pinyin: 'liaoning ln sy dl' },
  { code: 'jl', name: '吉林', aliases: ['长春'], pinyin: 'jilin jl cc' },
  { code: 'hl', name: '黑龙江', aliases: ['哈尔滨'], pinyin: 'heilongjiang hlj heb' },
  { code: 'sh', name: '上海', aliases: ['上海市', '沪'], pinyin: 'shanghai sh' },
  { code: 'js', name: '江苏', aliases: ['南京', '苏州', '无锡', '镇江', '扬州'], pinyin: 'jiangsu js nj sz wx' },
  { code: 'zj', name: '浙江', aliases: ['杭州', '宁波', '温州'], pinyin: 'zhejiang zj hz nb' },
  { code: 'ah', name: '安徽', aliases: ['合肥'], pinyin: 'anhui ah hf' },
  { code: 'fj', name: '福建', aliases: ['福州', '厦门', '泉州'], pinyin: 'fujian fj fz xm' },
  { code: 'jx', name: '江西', aliases: ['南昌'], pinyin: 'jiangxi jx nc' },
  { code: 'sd', name: '山东', aliases: ['济南', '青岛'], pinyin: 'shandong sd jn qd' },
  { code: 'ha', name: '河南', aliases: ['郑州'], pinyin: 'henan ha zz' },
  { code: 'hb', name: '湖北', aliases: ['武汉'], pinyin: 'hubei hb wh' },
  { code: 'hn', name: '湖南', aliases: ['长沙'], pinyin: 'hunan hn cs' },
  { code: 'gd', name: '广东', aliases: ['广州', '深圳', '东莞', '佛山', '粤'], pinyin: 'guangdong gd gz sz' },
  { code: 'gx', name: '广西', aliases: ['南宁'], pinyin: 'guangxi gx nn' },
  { code: 'hi', name: '海南', aliases: ['海口', '三亚'], pinyin: 'hainan hi hk' },
  { code: 'cq', name: '重庆', aliases: ['重庆市', '渝'], pinyin: 'chongqing cq' },
  { code: 'sc', name: '四川', aliases: ['成都', '川'], pinyin: 'sichuan sc cd' },
  { code: 'gz', name: '贵州', aliases: ['贵阳'], pinyin: 'guizhou gz gy' },
  { code: 'yn', name: '云南', aliases: ['昆明'], pinyin: 'yunnan yn km' },
  { code: 'xz', name: '西藏', aliases: ['拉萨'], pinyin: 'xizang xz ls' },
  { code: 'sn', name: '陕西', aliases: ['西安'], pinyin: 'shaanxi sn xa' },
  { code: 'gs', name: '甘肃', aliases: ['兰州'], pinyin: 'gansu gs lz' },
  { code: 'qh', name: '青海', aliases: ['西宁'], pinyin: 'qinghai qh xn' },
  { code: 'nx', name: '宁夏', aliases: ['银川'], pinyin: 'ningxia nx yc' },
  { code: 'xj', name: '新疆', aliases: ['乌鲁木齐'], pinyin: 'xinjiang xj wlmq' },
];

interface CarrierDef {
  code: CarrierCode;
  name: string;
  isp: 'telecom' | 'unicom' | 'mobile';
  keywords: readonly string[];
}

const CARRIERS: readonly CarrierDef[] = [
  { code: 'ct', name: '电信', isp: 'telecom', keywords: ['电信', 'ct', 'dx', 'telecom', 'cn2', '163'] },
  { code: 'cu', name: '联通', isp: 'unicom', keywords: ['联通', 'cu', 'lt', 'unicom', '9929', '4837'] },
  { code: 'cm', name: '移动', isp: 'mobile', keywords: ['移动', 'cm', 'yd', 'mobile', 'cmi', 'cmin2'] },
];

export const ALL_ZSTATIC_TARGETS: readonly ZstaticTargetSuggestion[] = ZSTATIC_PROVINCES.flatMap(
  (prov) =>
    CARRIERS.flatMap((carrier) =>
      (['v4', 'v6'] as const).map((ver): ZstaticTargetSuggestion => {
        const host = `${prov.code}-${carrier.code}-${ver}.ip.zstaticcdn.com`;
        return {
          key: `${prov.code}-${carrier.code}-${ver}`,
          label: `${prov.name}${carrier.name}${ver === 'v6' ? ' (IPv6)' : ''}`,
          provinceCode: prov.code,
          provinceName: prov.name,
          carrier: carrier.code,
          carrierName: carrier.name,
          isp: carrier.isp,
          ipVersion: ver === 'v6' ? 6 : 4,
          host,
          target: `${host}:80`,
          recommendedMode: 'tcping',
        };
      }),
    ),
);

export function searchZstaticTargets(
  query: string,
  options: { ipVersion?: 4 | 6 | 'all'; limit?: number } = {},
): ZstaticTargetSuggestion[] {
  const { ipVersion = 'all', limit = 12 } = options;
  const q = query.trim().toLowerCase();

  const pool =
    ipVersion === 'all'
      ? ALL_ZSTATIC_TARGETS
      : ALL_ZSTATIC_TARGETS.filter((item) => item.ipVersion === ipVersion);

  if (!q) {
    // Default popular presets (Beijing/Shanghai/Guangdong × CT/CU/CM v4)
    const defaults = [
      'bj-ct-v4',
      'bj-cu-v4',
      'bj-cm-v4',
      'sh-ct-v4',
      'sh-cu-v4',
      'sh-cm-v4',
      'gd-ct-v4',
      'gd-cu-v4',
      'gd-cm-v4',
    ];
    return defaults
      .map((k) => pool.find((p) => p.key === k))
      .filter((x): x is ZstaticTargetSuggestion => x !== undefined)
      .slice(0, limit);
  }

  const wantsV6 = q.includes('v6') || q.includes('ipv6');
  const wantsV4 = q.includes('v4') || q.includes('ipv4');

  const scored: Array<{ item: ZstaticTargetSuggestion; score: number }> = [];

  for (const item of pool) {
    const prov = ZSTATIC_PROVINCES.find((p) => p.code === item.provinceCode);
    const carrier = CARRIERS.find((c) => c.code === item.carrier);
    if (!prov || !carrier) continue;

    const fullHaystack = [
      item.label,
      item.host,
      item.key,
      prov.name,
      ...prov.aliases,
      prov.pinyin,
      carrier.name,
      ...carrier.keywords,
    ]
      .join(' ')
      .toLowerCase();

    // Check compact direct match (e.g. "北京电信", "上海联通", "gz-cm")
    let score = 0;
    const compactLabel = `${prov.name}${carrier.name}`.toLowerCase();
    if (compactLabel === q) {
      score += 120;
    } else if (compactLabel.includes(q) || item.host.includes(q)) {
      score += 80;
    }

    // Check multi-part match (province keyword + carrier keyword)
    const provMatched =
      q.includes(prov.name) ||
      prov.aliases.some((a) => q.includes(a)) ||
      prov.pinyin.split(' ').some((tok) => tok.length >= 2 && q.includes(tok));
    const carrierMatched = carrier.keywords.some((kw) => q.includes(kw));

    if (provMatched && carrierMatched) {
      score += 100;
    } else if (provMatched) {
      score += 50;
    } else if (carrierMatched) {
      score += 30;
    } else {
      // Token-based fallback
      const tokens = q.split(/\s+/).filter(Boolean);
      if (tokens.length > 0 && tokens.every((t) => fullHaystack.includes(t))) {
        score += 40;
      }
    }

    if (score > 0) {
      if (wantsV6 && item.ipVersion === 6) score += 25;
      else if (wantsV4 && item.ipVersion === 4) score += 25;
      else if (!wantsV6 && item.ipVersion === 4) score += 10; // Prefer v4 by default
      scored.push({ item, score });
    }
  }

  return scored
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((s) => s.item);
}
