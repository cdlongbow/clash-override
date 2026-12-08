/***
 * Clash Verge Rev / Mihomo Party 优化脚本
 * 原作者: dahaha-365 (YaNet)
 * Github：https://github.com/dahaha-365/YaNet
 */

function stringToArray(val) {
  if (Array.isArray(val)) return val
  if (typeof val !== 'string') return []
  return val
    .split(';')
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
}

// --- 1. 静态配置区域 ---

const _skipIps =
  '10.0.0.0/8;100.64.0.0/10;127.0.0.0/8;169.254.0.0/16;172.16.0.0/12;192.168.0.0/16;198.18.0.0/16;FC00::/7;FE80::/10;::1/128'

// DNS 配置
const _chinaDohDns = 'https://doh.pub/dns-query;https://dns.alidns.com/dns-query'
const _foreignDohDns = 'https://dns.google/dns-query;https://dns.adguard-dns.com/dns-query'
const _chinaIpDns = '119.29.29.29;223.5.5.5'
const _foreignIpDns = '8.8.8.8;94.140.14.14'

const defaultArgs = {
  enable: true,
  ruleSet: 'all',
  regionSet: 'all',
  interfaceName: '',
  excludeHighPercentage: true,
  globalRatioLimit: 2,
  skipIps: _skipIps,
  defaultDNS: _chinaIpDns,
  directDNS: _chinaIpDns,
  chinaDNS: _chinaDohDns,
  foreignDNS: _foreignDohDns,
  dns: true,
  sniffer: false,
  mode: 'default',
  ipv6: false,
  logLevel: 'error',
  githubProxy: '',
}

let args = typeof $arguments !== 'undefined' ? $arguments : defaultArgs

args = {
  ...defaultArgs,
  ...Object.fromEntries(
    Object.entries(args)
      .filter(([_, value]) => value !== undefined)
      .map(([key, value]) => {
        // 仅处理字符串类型
        if (typeof value === 'string') {
          const trimmed = value.trim()

          // 转换布尔字符串
          if (trimmed === 'true') return [key, true]
          if (trimmed === 'false') return [key, false]

          // 转换数字字符串（仅当字符串与数字的 toString() 完全一致时）
          if (trimmed !== '' && !isNaN(trimmed) && String(Number(trimmed)) === trimmed) {
            return [key, Number(trimmed)]
          }
        }
        return [key, value] // 保持原值
      })
  ),
}

/**
 * 如果是直接在软件中粘贴脚本的，就手动修改下面这几个变量实现自定义配置
 */
let {
  enable = args.enable ?? true,
  ruleSet = args.ruleSet ?? 'all', // 支持 'all' 或 'openai,youtube,ads' 这种格式
  regionSet = args.regionSet ?? 'all', // 匹配 regionDefinitions.name 前两个字母 (严格大小写)
  interfaceName = args.interfaceName ?? '',
  excludeHighPercentage = args.excludeHighPercentage ?? false,
  globalRatioLimit = args.globalRatioLimit ?? 2,
  skipIps = args.skipIps ?? _skipIps,
  defaultDNS = args.defaultDNS ?? _chinaIpDns,
  directDNS = args.directDNS ?? _chinaIpDns,
  chinaDNS = args.chinaDNS ?? _chinaDohDns,
  foreignDNS = args.foreignDNS ?? _foreignDohDns,
  dns = args.dns ?? false,
  sniffer = args.sniffer ?? false,
  mode = args.mode ?? '',
  ipv6 = args.ipv6 ?? false,
  logLevel = args.logLevel ?? 'error',
  githubProxy = args.githubProxy ?? '',
} = args

/**
 * 模式配置
 */
if (['securest', 'secure', 'default', 'fast', 'fastest'].includes(mode)) {
  switch (mode) {
    case 'securest':
      defaultDNS = _foreignIpDns
      directDNS = _foreignDohDns
      break
    case 'secure':
      defaultDNS = _foreignIpDns
      directDNS = _chinaDohDns
      chinaDNS = _chinaDohDns
      foreignDNS = _foreignDohDns
      break
    case 'fast':
      defaultDNS = _chinaIpDns
      directDNS = _chinaIpDns
      chinaDNS = _chinaIpDns
      foreignDNS = _chinaDohDns
      break
    case 'fastest':
      defaultDNS = _chinaIpDns
      directDNS = _chinaIpDns
      chinaDNS = _chinaIpDns
      foreignDNS = _chinaIpDns
      break
    default:
      defaultDNS = _chinaIpDns
      directDNS = _chinaIpDns
      chinaDNS = _chinaDohDns
      foreignDNS = _chinaDohDns
      break
  }
}

skipIps = stringToArray(skipIps)
defaultDNS = stringToArray(defaultDNS)
directDNS = stringToArray(directDNS)
chinaDNS = stringToArray(chinaDNS)
foreignDNS = stringToArray(foreignDNS)

/**
 * 分流规则配置，会自动生成对应的策略组
 * 设置的时候可遵循“最小，可用”原则，把自己不需要的规则全禁用掉，提高效率
 * true = 启用
 * false = 禁用
 */
let ruleOptions = {
  apple: false,
  microsoft: false,
  github: false,
  google: false,
  openai: false,
  spotify: false,
  youtube: false,
  bahamut: false,
  netflix: false,
  tiktok: false,
  disney: false,
  pixiv: false,
  hbo: false,
  mediaHMT: false,
  biliintl: false,
  tvb: false,
  hulu: false,
  primevideo: false,
  telegram: false,
  line: false,
  whatsapp: false,
  games: false,
  japan: false,
  ads: false,
}

if (ruleSet === 'all') {
  Object.keys(ruleOptions).forEach((key) => (ruleOptions[key] = true))
} else if (typeof ruleSet === 'string') {
  const enabledKeys = ruleSet.split(';').map((s) => s.trim())
  enabledKeys.forEach((key) => {
    if (Object.prototype.hasOwnProperty.call(ruleOptions, key)) {
      ruleOptions[key] = true
    }
  })
}

// 初始规则
const rules = [
  'DST-PORT,22,直连', // Git SSH（必须放首位，防止密钥协商失败）
  'DST-PORT,3389,直连', // Windows远程连接
  'DST-PORT,5938,直连', // TeamViewer（核心端口，含TCP/UDP）
  'DST-PORT,7070,直连', // AnyDesk（主端口，含TCP/UDP音视频流）
  'DST-PORT,19966,直连', // 向日葵远程控制
  'DST-PORT,21114-21119,直连', // RustDesk（含WebSocket中继端口）
  'DST-PORT,4118,直连', // 蒲公英P2P穿透
  'DST-PORT,7654,直连', // N2N SuperNode端口
  'DST-PORT,9118,直连', // 节点小宝端口
  'DST-PORT,50000-50100,直连', // AnyDesk/RustDesk备用中继端口（关键！）
  'DST-PORT,5353,直连', // 向日葵内网穿透
  'DST-PORT,9118,直连', // 节点小宝
  'GEOSITE,category-collaborate-cn,直连',
  'GEOSITE,category-container,默认节点',
  // 'GEOSITE,category-netdisk-!cn,默认节点',
  'RULE-SET,applications,下载软件',
]

// 地区定义 (Icons 更新为 GitHub Raw)
const allRegionDefinitions = [
  {
    name: 'HK香港',
    regex: /(?:^|[^a-z0-9])(?:hk|hongkong|hong kong)(?:[^a-z0-9]|$)|港|🇭🇰/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Hong_Kong.png',
  },
  {
    name: 'US美国',
    regex: /(?:^|[^a-z0-9])(?:us|usa|american|united states)(?:[^a-z0-9]|$)|美|🇺🇸/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/United_States.png',
  },
  {
    name: 'JP日本',
    regex: /(?:^|[^a-z0-9])(?:jp|japan)(?:[^a-z0-9]|$)|日本|🇯🇵/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Japan.png',
  },
  {
    name: 'KR韩国',
    regex: /(?:^|[^a-z0-9])(?:kr|korea)(?:[^a-z0-9]|$)|韩|🇰🇷/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Korea.png',
  },
  {
    name: 'SG新加坡',
    regex: /(?:^|[^a-z0-9])(?:sg|singapore)(?:[^a-z0-9]|$)|新加坡|🇸🇬/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Singapore.png',
  },
  {
    name: 'CN中国大陆',
    regex: /(?:^|[^a-z0-9])(?:cn|china)(?:[^a-z0-9]|$)|中国|🇨🇳/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/China_Map.png',
  },
  {
    name: 'TW台湾省',
    regex: /(?:^|[^a-z0-9])(?:tw|taiwan|tai wan)(?:[^a-z0-9]|$)|台湾|台灣|🇹🇼/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/China.png',
  },
  {
    name: 'GB英国',
    regex: /(?:^|[^a-z0-9])(?:uk|united kingdom|great britain)(?:[^a-z0-9]|$)|英|🇬🇧/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/United_Kingdom.png',
  },
  {
    name: 'DE德国',
    regex: /(?:^|[^a-z0-9])(?:de|germany)(?:[^a-z0-9]|$)|德国|🇩🇪/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Germany.png',
  },
  {
    name: 'MY马来西亚',
    regex: /(?:^|[^a-z0-9])(?:my|malaysia)(?:[^a-z0-9]|$)|马来|🇲🇾/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Malaysia.png',
  },
  {
    name: 'TK土耳其',
    regex: /(?:^|[^a-z0-9])(?:tk|turkey)(?:[^a-z0-9]|$)|土耳其|🇹🇷/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Turkey.png',
  },
  {
    name: 'CA加拿大',
    regex: /(?:^|[^a-z0-9])(?:ca|canada)(?:[^a-z0-9]|$)|加拿大|🇨🇦/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Canada.png',
  },
  {
    name: 'AU澳大利亚',
    regex: /(?:^|[^a-z0-9])(?:au|australia|sydney)(?:[^a-z0-9]|$)|澳大利亚|🇦🇺/i,
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Australia.png',
  },
]

let regionDefinitions = []
if (regionSet === 'all') {
  regionDefinitions = allRegionDefinitions
} else {
  const enabledRegions = regionSet.split(';').map((s) => s.trim())
  regionDefinitions = allRegionDefinitions.filter((r) => {
    const prefix = r.name.substring(0, 2) // 获取前两个字母
    return enabledRegions.includes(prefix)
  })
}

const dnsConfig = {
  enable: !!dns,
  listen: '127.0.0.1:1053',
  ipv6: !!ipv6,
  'log-level': logLevel,
  'prefer-h3': false,
  'use-hosts': true,
  'use-system-hosts': true,
  'respect-rules': true,
  'enhanced-mode': 'fake-ip',
  'fake-ip-range': '198.18.0.0/16',
  'fake-ip-filter-mode': 'whitelist',
  'fake-ip-filter': [
    'geosite:jetbrains-ai',
    'geosite:category-ai-!cn',
    'geosite:category-ai-chat-!cn',
    'geosite:category-games-!cn',
    'geosite:category-cdn-!cn',
    'geosite:telegram',
    // 'geosite:x',
    'geosite:google',
    'geosite:amazon',
    'geosite:category-bank-jp',
    'geosite:category-communication',
    'geosite:gfw',
    // 'geosite:geolocation-!cn',
  ],
  nameserver: chinaDNS,
  'default-nameserver': defaultDNS,
  'direct-nameserver': directDNS,
  // fallback: foreignDNS,
  // 'fallback-filter': {
  //   geoip: true,
  //   'geoip-code': 'CN',
  // },
  'proxy-server-nameserver': chinaDNS,
  'nameserver-policy': {
    'geosite:private': 'system',
    'geosite:tld-cn,cn,steam@cn,category-games@cn,microsoft@cn,apple@cn,category-game-platforms-download@cn,category-public-tracker':
      chinaDNS,
    'geosite:gfw,jetbrains-ai,category-ai-!cn,category-ai-chat-!cn': foreignDNS,
    // 'geosite:telegram': foreignDNS,
  },
}

// 通用配置
const ruleProviderCommon = {
  type: 'http',
  format: 'yaml',
  interval: 86400,
}
const groupBaseOption = {
  interval: 300,
  timeout: 3000,
  url: 'https://www.gstatic.com/generate_204',
  lazy: true,
  'max-failed-times': 3,
  hidden: false,
}

// 预定义 Rule Providers
const ruleProviders = {
  applications: {
    ...ruleProviderCommon,
    behavior: 'classical',
    format: 'text',
    url: 'https://github.com/DustinWin/ruleset_geodata/raw/643fe502f4f25a27ac5f7349b88e886d525819e9/applications.list',
    path: './ruleset/DustinWin/applications.list',
  },
}

// 倍率正则预编译
const multiplierRegex = /(?<=[xX✕✖⨉倍率])([1-9]+(\.\d+)*|0{1}\.\d+)(?=[xX✕✖⨉倍率])*/i

// --- 2. 服务规则数据结构 ---
// Icons 更新为 GitHub Raw
const serviceConfigs = [
  {
    key: 'openai',
    name: '国外AI',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/ChatGPT.png',
    url: 'https://chat.openai.com/cdn-cgi/trace',
    rules: [
      'GEOSITE,jetbrains-ai,国外AI',
      'GEOSITE,category-ai-!cn,国外AI',
      'GEOSITE,category-ai-chat-!cn,国外AI',
      'DOMAIN-SUFFIX,meta.ai,国外AI',
      'DOMAIN-SUFFIX,meta.com,国外AI',
    ],
  },
  {
    key: 'youtube',
    name: 'YouTube',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/YouTube.png',
    url: 'https://www.youtube.com/s/desktop/494dd881/img/favicon.ico',
    rules: ['GEOSITE,youtube,YouTube'],
  },
  {
    key: 'mediaHMT',
    name: '港澳台媒体',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/TVB.png',
    url: 'https://viu.tv/',
    rules: ['RULE-SET,hk-media,港澳台媒体', 'RULE-SET,tw-media,港澳台媒体'],
    providers: [
      {
        key: 'hk-media',
        url: 'https://ruleset.skk.moe/Clash/non_ip/stream_hk.txt',
        path: './ruleset/ruleset.skk.moe/stream_hk.txt',
        format: 'text',
        behavior: 'classical',
      },
      {
        key: 'tw-media',
        url: 'https://ruleset.skk.moe/Clash/non_ip/stream_tw.txt',
        path: './ruleset/ruleset.skk.moe/stream_tw.txt',
        format: 'text',
        behavior: 'classical',
      },
    ],
  },
  {
    key: 'biliintl',
    name: '哔哩哔哩东南亚',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/bilibili_3.png',
    url: 'https://www.bilibili.tv/',
    rules: ['GEOSITE,biliintl,哔哩哔哩东南亚'],
  },
  {
    key: 'bahamut',
    name: '巴哈姆特',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Bahamut.png',
    url: 'https://ani.gamer.com.tw/ajax/getdeviceid.php',
    rules: ['GEOSITE,bahamut,巴哈姆特'],
  },
  {
    key: 'disney',
    name: 'Disney+',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Disney+.png',
    url: 'https://disney.api.edge.bamgrid.com/devices',
    rules: ['GEOSITE,disney,Disney+'],
  },
  {
    key: 'netflix',
    name: 'NETFLIX',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Netflix.png',
    url: 'https://api.fast.com/netflix/speedtest/v2?https=true',
    rules: ['GEOSITE,netflix,NETFLIX'],
  },
  {
    key: 'tiktok',
    name: 'Tiktok',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/TikTok.png',
    url: 'https://www.tiktok.com/',
    rules: ['GEOSITE,tiktok,Tiktok'],
  },
  {
    key: 'spotify',
    name: 'Spotify',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Spotify.png',
    url: 'https://spclient.wg.spotify.com/signup/public/v1/account',
    rules: ['GEOSITE,spotify,Spotify'],
  },
  {
    key: 'pixiv',
    name: 'Pixiv',
    icon: 'https://play-lh.googleusercontent.com/8pFuLOHF62ADcN0ISUAyEueA5G8IF49mX_6Az6pQNtokNVHxIVbS1L2NM62H-k02rLM=w240-h480-rw',
    url: 'http://spclient.wg.spotify.com/signup/public/v1/account',
    rules: ['GEOSITE,pixiv,Pixiv'],
  },
  {
    key: 'hbo',
    name: 'HBO',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/HBO.png',
    url: 'https://www.hbo.com/favicon.ico',
    rules: ['GEOSITE,hbo,HBO'],
  },
  {
    key: 'primevideo',
    name: 'Prime Video',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Prime_Video.png',
    url: 'https://m.media-amazon.com/images/G/01/digital/video/web/logo-min-remaster.png',
    rules: ['GEOSITE,primevideo,Prime Video'],
  },
  {
    key: 'hulu',
    name: 'Hulu',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Hulu.png',
    url: 'https://auth.hulu.com/v4/web/password/authenticate',
    rules: ['GEOSITE,hulu,Hulu'],
  },
  {
    key: 'telegram',
    name: 'Telegram',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Telegram.png',
    url: 'https://www.telegram.org/img/website_icon.svg',
    rules: ['GEOIP,telegram,Telegram'],
  },
  {
    key: 'whatsapp',
    name: 'WhatsApp',
    icon: 'https://raw.githubusercontent.com/Hawaiine/Oasisic-Icons/f0f3bc2a44616885682ee5f0e5921540b964e2d8/icons/Meta/Facebook/WhatsApp/WhatsApp.png',
    url: 'https://web.whatsapp.com/data/manifest.json',
    rules: ['GEOSITE,whatsapp,WhatsApp'],
  },
  {
    key: 'line',
    name: 'Line',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Line.png',
    url: 'https://line.me/page-data/app-data.json',
    rules: ['GEOSITE,line,Line'],
  },
  {
    key: 'games',
    name: '游戏专用',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Game.png',
    rules: ['GEOSITE,category-games@cn,国内网站', 'GEOSITE,category-games,游戏专用'],
  },
  {
    key: 'ads',
    name: '广告过滤',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Advertising.png',
    rules: ['GEOSITE,category-ads-all,广告过滤', 'RULE-SET,adblockmihomo,广告过滤'],
    providers: [
      {
        key: 'adblockmihomo',
        url: 'https://github.com/217heidai/adblockfilters/raw/2936f021d2dcaefa8b17f149f58c2ffad87ef632/rules/adblockmihomo.mrs',
        path: './ruleset/adblockfilters/adblockmihomo.mrs',
        format: 'mrs',
        behavior: 'domain',
      },
    ],
    reject: true,
  },
  {
    key: 'apple',
    name: '苹果服务',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Apple_2.png',
    url: 'https://www.apple.com/library/test/success.html',
    rules: ['GEOSITE,apple-cn,苹果服务'],
  },
  {
    key: 'google',
    name: '谷歌服务',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Google_Search.png',
    url: 'https://www.google.com/generate_204',
    rules: ['GEOSITE,google,谷歌服务'],
  },
  {
    key: 'github',
    name: 'Github',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/GitHub.png',
    url: 'https://github.com/robots.txt',
    rules: ['GEOSITE,github,Github'],
  },
  {
    key: 'microsoft',
    name: '微软服务',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Microsoft.png',
    url: 'https://www.msftconnecttest.com/connecttest.txt',
    rules: ['GEOSITE,microsoft@cn,国内网站', 'GEOSITE,microsoft,微软服务'],
  },
  {
    key: 'japan',
    name: '日本网站',
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/JP.png',
    url: 'https://r.r10s.jp/com/img/home/logo/touch.png',
    rules: ['RULE-SET,category-bank-jp,日本网站', 'GEOIP,jp,日本网站,no-resolve'],
    providers: [
      {
        key: 'category-bank-jp',
        url: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/392a6fcbabfda5d4d4e3948e723aa29f312ba926/geo/geosite/category-bank-jp.mrs',
        path: './ruleset/MetaCubeX/category-bank-jp.mrs',
        format: 'mrs',
        behavior: 'domain',
      },
    ],
  },
]

// --- 3. 主入口 ---

const runtimeState = {
  rules: rules.slice(),
  ruleProviders: JSON.parse(JSON.stringify(ruleProviders)),
}

function main(config) {
  if (!enable) return config


  rules.splice(0, rules.length, ...runtimeState.rules)
  Object.keys(ruleProviders).forEach((key) => delete ruleProviders[key])
  Object.assign(ruleProviders, JSON.parse(JSON.stringify(runtimeState.ruleProviders)))
  // === 以下为用户自定义优先规则 ===
  const customRules = [
    "DOMAIN-SUFFIX,libredmm.com,DIRECT",
    "DOMAIN-SUFFIX,api.tmdb.org,DIRECT",
    "DOMAIN,api.thejavdb.net,DIRECT",
    "DOMAIN-SUFFIX,epg.pw,DIRECT",
    "DOMAIN-SUFFIX,dmmsee.cyou,DIRECT",
    "DOMAIN-SUFFIX,c97k.com,DIRECT",
    "DOMAIN-SUFFIX,javdb573.com,DIRECT",
    "DOMAIN-SUFFIX,javdb.com,US美国",
    "IP-CIDR,15.204.105.50/32,默认节点,no-resolve",
    "DOMAIN-SUFFIX,github.com,默认节点",
    "DOMAIN-SUFFIX,githubusercontent.com,默认节点",
    "DOMAIN-SUFFIX,dmm.co.jp,JP日本",
    "DOMAIN-SUFFIX,dmm.com,JP日本",
    "DOMAIN-SUFFIX,fanza.jp,JP日本",
    "DOMAIN-SUFFIX,fanza.tv,JP日本",
    "DOMAIN-SUFFIX,mgstage.com,JP日本",
    "DOMAIN-SUFFIX,prestige-av.com,JP日本",
    "DOMAIN-SUFFIX,s1s1s1.com,JP日本",
    "DOMAIN-SUFFIX,moodyz.com,JP日本",
    "DOMAIN-SUFFIX,sod.co.jp,JP日本",
    "DOMAIN-SUFFIX,ideapocket.com,JP日本",
    "DOMAIN-SUFFIX,attackerstv.com,JP日本",
    "DOMAIN-SUFFIX,kawaiikawaii.jp,JP日本",
    "DOMAIN-SUFFIX,1pondo.tv,JP日本",
    "DOMAIN-SUFFIX,caribbeancom.com,JP日本",
    "DOMAIN-SUFFIX,heyzo.com,JP日本",
    "DOMAIN-SUFFIX,tokyo-hot.com,JP日本",
    "DOMAIN-SUFFIX,pacopacomama.com,JP日本",
    "DOMAIN-SUFFIX,10musume.com,JP日本",
    "DOMAIN-SUFFIX,muramura.tv,JP日本",
    "DOMAIN-SUFFIX,knights-visual.com,JP日本",
    "DOMAIN-SUFFIX,video.fc2.com,JP日本",
    "DOMAIN-SUFFIX,adult.contents.fc2.com,JP日本",
    "DOMAIN-SUFFIX,javlibrary.com,默认节点",
    "DOMAIN-SUFFIX,javbus.com,默认节点",
    "DOMAIN-SUFFIX,avdanyuwiki.com,默认节点",
    "DOMAIN-SUFFIX,javtrailers.com,默认节点",
    "DOMAIN-SUFFIX,r18.dev,默认节点",
    "DOMAIN-SUFFIX,missav.com,默认节点",
    "DOMAIN-SUFFIX,missav.ws,默认节点",
    "DOMAIN-SUFFIX,jable.tv,默认节点",
    "DOMAIN-SUFFIX,netflav.com,默认节点",
    "DOMAIN-SUFFIX,123av.com,默认节点",
    "DOMAIN-SUFFIX,njav.tv,默认节点",
    "DOMAIN-SUFFIX,amazon.co.jp,JP日本",
    "DOMAIN-SUFFIX,seesaa.jp,JP日本",
    "DOMAIN-SUFFIX,xcity.jp,JP日本",
    "DOMAIN-KEYWORD,mgstage,JP日本"
  ]
  for (let i = customRules.length - 1; i >= 0; i--) {
    rules.unshift(customRules[i])
  }
  // === 自定义规则结束 ===
  if (!Array.isArray(config.proxies)) {
    config.proxies = []
  }
  const proxies = config.proxies
  const proxyCount = proxies.length
  const providerNames =
    typeof config?.['proxy-providers'] === 'object' ? Object.keys(config['proxy-providers']) : []
  const proxyProviderCount = providerNames.length
  const useAllProviders = proxyCount === 0 && proxyProviderCount > 0

  if (proxyCount === 0 && proxyProviderCount === 0) {
    throw new Error('配置文件中未找到任何代理')
  }

  // 3.1 覆盖基础配置
  config['allow-lan'] = config['allow-lan'] ?? true
  config['bind-address'] = config['bind-address'] ?? (config['allow-lan'] ? '*' : '127.0.0.1')
  config['mode'] = 'rule'
  config['ipv6'] = !!ipv6
  config['external-controller'] = config['external-controller'] ?? '127.0.0.1:9090'
  config['external-controller-cors'] = config['external-controller-cors'] ?? {
    'allow-origins': [],
    'allow-private-network': false,
  }
  config['port'] = config['port'] ?? 7890
  config['socks-port'] = config['socks-port'] ?? 7891
  config['mixed-port'] = config['mixed-port'] ?? 7892
  config['redir-port'] = config['redir-port'] ?? 7893
  config['tproxy-port'] = config['tproxy-port'] ?? 7894
  config['external-ui'] = 'ui'
  config['external-ui-url'] = `${githubProxy}https://github.com/Zephyruso/zashboard/releases/download/v3.30.0/dist.zip`
  if (config.dns?.['proxy-server-nameserver']) {
    dnsConfig['proxy-server-nameserver'] = config.dns?.['proxy-server-nameserver']
  }
  if (config.dns?.['proxy-server-nameserver-policy']) {
    dnsConfig['proxy-server-nameserver-policy'] = config.dns?.['proxy-server-nameserver-policy']
  }
  config['dns'] = dnsConfig
  config['profile'] = {
    'store-selected': true,
    'store-fake-ip': true,
  }
  config['unified-delay'] = true
  config['tcp-concurrent'] = true
  config['keep-alive-interval'] = 1800
  config['find-process-mode'] = 'strict'
  config['geodata-mode'] = false
  config['geodata-loader'] = 'memconservative'
  config['geo-auto-update'] = true
  config['geo-update-interval'] = 24

  if (interfaceName.length > 0) {
    config['interface-name'] = interfaceName
  }

  config['sniffer'] = {
    enable: sniffer,
    'force-dns-mapping': true,
    'parse-pure-ip': true,
    'override-destination': true,
    sniff: {
      TLS: {
        ports: [443, 8443],
      },
      HTTP: {
        ports: [80, '8080-8880'],
      },
      QUIC: {
        ports: [443, 8443],
      },
    },
    'skip-src-address': skipIps.filter((ip) => ip !== '198.18.0.0/16'),
    // 'skip-dst-address': skipIps,
    // 'force-domain': [
    //   '+.google.com',
    //   '+.googleapis.com',
    //   '+.googleusercontent.com',
    //   '+.youtube.com',
    //   '+.facebook.com',
    //   '+.messenger.com',
    //   '+.fbcdn.net',
    //   'fbcdn-a.akamaihd.net',
    // ],
    'skip-domain': ['Mijia Cloud', '+.oray.com'],
  }

  config['ntp'] = {
    enable: true,
    'write-to-system': false,
    server: 'cn.ntp.org.cn',
  }
  config['tun'] = {
    enable: false,
    stack: 'mixed',
    device: 'utun1999',
    'auto-route': true,
    'auto-redirect': true,
    'auto-detect-interface': true,
    'strict-route': true,
    mtu: 1500,
    gso: true,
    'gso-max-size': 65536,
    'exclude-interface': ['NodeBabyLink'],
    'route-exclude-address': skipIps.filter((ip) => ip !== '198.18.0.0/16'),
    'dns-hijack': ['any:53', 'tcp://any:53'],
    ...(config.tun && typeof config.tun === 'object' ? config.tun : {}),
  }
  config['geox-url'] = {
    geoip: `${githubProxy}https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip-lite.dat`,
    geosite: `${githubProxy}https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat`,
    mmdb: `${githubProxy}https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb`,
    asn: `${githubProxy}https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb`,
  }

  const upsertProxy = (proxy) => {
    const index = proxies.findIndex((item) => item && item.name === proxy.name)
    if (index >= 0) {
      proxies[index] = { ...proxies[index], ...proxy }
    } else {
      proxies.push(proxy)
    }
  }
  upsertProxy({
    name: '直连',
    type: 'direct',
    udp: true,
    'routing-mark': 5555,
  })

  upsertProxy({
    name: '拒绝',
    type: 'reject',
    udp: false,
  })

  // 3.2 高效代理分类 (单次遍历)
  const regionGroups = {}
  regionDefinitions.forEach(
    (r) =>
      (regionGroups[r.name] = {
        ...r,
        proxies: [],
      })
  )
  const otherProxies = []

  for (let i = 0; i < proxyCount; i++) {
    const proxy = proxies[i]
    const name = proxy.name
    let matched = false

    // 检查倍率
    if (excludeHighPercentage) {
      const match = multiplierRegex.exec(name)
      if (match && parseFloat(match[1]) > globalRatioLimit) {
        continue
      }
    }

    // 尝试匹配地区
    for (const region of regionDefinitions) {
      if (region.regex.test(name)) {
        regionGroups[region.name].proxies.push(name)
        matched = true
        break
      }
    }

    if (!matched) {
      otherProxies.push(name)
    }
  }

  const allProxyNames = []
  Object.keys(regionGroups).forEach((key) => {
    const list = regionGroups[key].proxies
    for (let i = 0; i < list.length; i++) {
      allProxyNames.push(list[i])
    }
  })
  for (let i = 0; i < otherProxies.length; i++) {
    allProxyNames.push(otherProxies[i])
  }

  const dropProxyTypes = ["direct", "reject", "reject-drop", "pass", "compatible"]
  const dropNameTokens = ["直连", "拒绝", "放行", "屏蔽", "拦截", "direct", "reject", "pass", "compatible"]
  const excludedProxyNames = Object.create(null)
  const markExcluded = (name) => {
    if (typeof name === 'string' && name.length > 0) {
      excludedProxyNames[name] = true
    }
  }
  for (let i = 0; i < proxies.length; i++) {
    const item = proxies[i]
    const name = item && typeof item.name === 'string' ? item.name : ''
    if (!name) {
      continue
    }
    const type = item && typeof item.type === 'string' ? item.type.toLowerCase() : ''
    if (dropProxyTypes.indexOf(type) >= 0) {
      markExcluded(name)
    }
    const firstToken = name.trim().toLowerCase().split(/[|\/\-_.,:\s]+/)[0]
    for (let d = 0; d < dropNameTokens.length; d++) {
      if (firstToken === dropNameTokens[d]) {
        markExcluded(name)
      }
    }
  }

  const isUsableProxyName = (name) =>
    !excludedProxyNames[name] &&
    name !== '直连' &&
    name !== '拒绝' &&
    !name.includes('中国') &&
    !name.includes('CN') &&
    !name.includes('China') &&
    !name.includes('未知')

  const usableProxyNames = allProxyNames.filter(isUsableProxyName)
  const otherNodeNames = otherProxies.filter(isUsableProxyName)

  const generatedRegionGroups = []
  regionDefinitions.forEach((r) => {
    const groupData = regionGroups[r.name]
    const regionProxyNames = groupData.proxies.filter(isUsableProxyName)
    if (regionProxyNames.length > 0) {
      generatedRegionGroups.push({
        ...groupBaseOption,
        name: r.name,
        type: 'url-test',
        tolerance: 50,
        icon: r.icon,
        proxies: regionProxyNames,
      })
    }
  })

  const regionGroupNames = generatedRegionGroups.map((g) => g.name).sort()

  if ((otherNodeNames.length > 0 || useAllProviders)) {
    generatedRegionGroups.push({
      ...groupBaseOption,
      name: '其他节点',
      type: 'url-test',
      tolerance: 50,
      proxies: otherNodeNames,
      ...(useAllProviders ? { use: providerNames } : {}),
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/World_Map.png',
    })
  }

  // 3.3 构建功能策略组
  const functionalGroups = []
  const autoSelectMax = 80
  const autoSelectProxies = (function () {
    if (!(autoSelectMax > 0) || usableProxyNames.length <= autoSelectMax) {
      return usableProxyNames
    }
    const groupKeys = Object.keys(regionGroups)
    const ownerOf = Object.create(null)
    for (let k = 0; k < groupKeys.length; k++) {
      const list = regionGroups[groupKeys[k]].proxies
      for (let i = 0; i < list.length; i++) {
        if (ownerOf[list[i]] === undefined) {
          ownerOf[list[i]] = groupKeys[k]
        }
      }
    }
    const owners = []
    const buckets = {}
    for (let i = 0; i < usableProxyNames.length; i++) {
      const name = usableProxyNames[i]
      const owner = ownerOf[name] === undefined ? '_' : ownerOf[name]
      if (!buckets[owner]) {
        buckets[owner] = []
        owners.push(owner)
      }
      buckets[owner].push(name)
    }
    const cursor = {}
    const picked = []
    let added = true
    while (picked.length < autoSelectMax && added) {
      added = false
      for (let o = 0; o < owners.length; o++) {
        const list = buckets[owners[o]]
        const at = cursor[owners[o]] || 0
        if (at < list.length) {
          cursor[owners[o]] = at + 1
          picked.push(list[at])
          added = true
          if (picked.length >= autoSelectMax) {
            break
          }
        }
      }
    }
    return picked.length > 0 ? picked : usableProxyNames.slice(0, autoSelectMax)
  })()


  functionalGroups.push({
    ...groupBaseOption,
    name: '自动选择',
    type: 'url-test',
    tolerance: 50,
    proxies: autoSelectProxies.length > 0 ? autoSelectProxies : ['直连'],
    ...(useAllProviders ? { use: providerNames } : {}),
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Available.png',
  })

  const fallbackGroups = []
  const fallbackGroupNames = []
  generatedRegionGroups.forEach((g) => {
    if (Array.isArray(g.proxies) && g.proxies.length > 1) {
      const fbName = '故障转移-' + g.name
      fallbackGroupNames.push(fbName)
      fallbackGroups.push({
        ...groupBaseOption,
        name: fbName,
        type: 'fallback',
        url: 'https://www.gstatic.com/generate_204',
        proxies: g.proxies,
        icon: g.icon,
      })
    }
  })
  for (let i = 0; i < fallbackGroups.length; i++) {
    generatedRegionGroups.push(fallbackGroups[i])
  }

  if (fallbackGroupNames.length > 0) {
    functionalGroups.push({
      ...groupBaseOption,
      name: '故障转移',
      type: 'select',
      proxies: fallbackGroupNames,
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Global.png',
    })
  }

  const manualRegionGroupNames = []
  const manualRegionGroups = [
  {
    "source": "JP日本",
    "name": "日本手动"
  }
]
  manualRegionGroups.forEach((item) => {
    const sourceGroup = generatedRegionGroups.find((g) => g.name === item.source)
    if (sourceGroup && Array.isArray(sourceGroup.proxies) && sourceGroup.proxies.length > 0) {
      manualRegionGroupNames.push(item.name)
      functionalGroups.push({
        ...groupBaseOption,
        name: item.name,
        type: 'select',
        proxies: sourceGroup.proxies.slice(),
        icon: sourceGroup.icon,
      })
    }
  })



  functionalGroups.push({
    ...groupBaseOption,
    name: '默认节点',
    type: 'select',
    proxies: ['自动选择', ...(fallbackGroupNames.length > 0 ? ['故障转移'] : []), ...manualRegionGroupNames, ...regionGroupNames, '其他节点', '直连'].filter((n) => n !== '其他节点' || (otherNodeNames.length > 0 || useAllProviders)),
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Proxy.png',
  })

  serviceConfigs.forEach((svc) => {
    if (ruleOptions[svc.key]) {
      rules.push(...svc.rules)

      if (Array.isArray(svc.providers)) {
        svc.providers.forEach((p) => {
          ruleProviders[p.key] = {
            ...ruleProviderCommon,
            behavior: p.behavior,
            format: p.format,
            url: p.url,
            path: p.path,
          }
        })
      }

      let groupProxies
      if (svc.reject) {
        groupProxies = ['拒绝', '直连', '默认节点']
      } else if (svc.key === 'biliintl' || svc.key === 'bahamut') {
        groupProxies = ['自动选择', ...(fallbackGroupNames.length > 0 ? ['故障转移'] : []), '默认节点', '直连', ...regionGroupNames]
      } else {
        groupProxies = ['自动选择', ...(fallbackGroupNames.length > 0 ? ['故障转移'] : []), '默认节点', ...regionGroupNames, '直连']
      }

      functionalGroups.push({
        ...groupBaseOption,
        name: svc.name,
        type: 'select',
        proxies: groupProxies,
        url: svc.url,
        icon: svc.icon,
      })
    }
  })

  // 3.4 添加通用兜底策略组
  rules.push(
    'GEOSITE,private,直连',
    'GEOSITE,category-public-tracker,直连',
    'GEOSITE,category-game-platforms-download@cn,直连',
    'GEOSITE,category-remote-control,直连',
    'GEOIP,private,直连,no-resolve',
    'GEOSITE,cn,直连',
    'GEOIP,cn,直连,no-resolve',
    // 'GEOSITE,geolocation-!cn,其他外网',
    'MATCH,其他外网'
  )

  functionalGroups.push(
    {
      ...groupBaseOption,
      name: '下载软件',
      type: 'select',
      proxies: ['直连', '拒绝', '默认节点', '国内网站', ...regionGroupNames],
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Download.png',
    },
    {
      ...groupBaseOption,
      name: '其他外网',
      type: 'select',
      proxies: ['自动选择', ...(fallbackGroupNames.length > 0 ? ['故障转移'] : []), '默认节点', '国内网站', ...regionGroupNames],
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/Streaming!CN.png',
      rules: ['GEOSITE,geolocation-!cn,其他外网'],
    },
    {
      ...groupBaseOption,
      name: '国内网站',
      type: 'select',
      proxies: ['直连', '默认节点', ...regionGroupNames],
      url: 'https://wifi.vivo.com.cn/generate_204',
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/StreamingCN.png',
    }
  )

  // 3.5 组装最终结果
  config['proxy-groups'] = [
    ...functionalGroups,
    ...generatedRegionGroups.sort((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base' })),
  ]

  config['rules'] = rules
  config['rule-providers'] = ruleProviders

  const groupList = config['proxy-groups'] || []
  const groupNames = groupList.map((group) => group.name)
  const proxyNames = proxies.map((proxy) => proxy.name).filter(Boolean)
  const duplicateGroupNames = groupNames.filter((name, index) => groupNames.indexOf(name) !== index)
  const duplicateProxyNames = proxyNames.filter((name, index) => proxyNames.indexOf(name) !== index)
  if (duplicateGroupNames.length > 0 || duplicateProxyNames.length > 0) {
    throw new Error('策略组或代理名重复: ' + [...new Set([...duplicateGroupNames, ...duplicateProxyNames])].join(', '))
  }
  const groupNameSet = new Set(groupNames)
  const proxyNameSet = new Set(proxyNames)
  const collisions = groupNames.filter((name) => proxyNameSet.has(name))
  if (collisions.length > 0) {
    throw new Error('策略组与代理重名: ' + collisions.join(', '))
  }
  const knownPolicies = new Set([...groupNameSet, ...proxyNameSet, 'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL'])
  const optionalPolicies = new Set([
    ...allRegionDefinitions.map((region) => region.name),
    ...allRegionDefinitions.map((region) => '故障转移-' + region.name),
    ...serviceConfigs.map((service) => service.name),
    '故障转移',
    '其他节点',
    '故障转移-其他节点',
    ...manualRegionGroupNames,
  ])
  const missingTargets = [...new Set(rules.map((rule) => {
    const parts = rule.split(',').map((part) => part.trim())
    const type = (parts[0] || '').toUpperCase()
    return type === 'MATCH' || type === 'FINAL' ? parts[1] : parts[2]
  }).filter((target) => target && !knownPolicies.has(target) && !optionalPolicies.has(target)))]
  if (missingTargets.length > 0) {
    throw new Error('规则目标不存在: ' + missingTargets.join(', '))
  }
  const missingMembers = []
  groupList.forEach((group) => {
    const members = Array.isArray(group.proxies) ? group.proxies : []
    members.forEach((member) => {
      if (!knownPolicies.has(member)) {
        missingMembers.push(group.name + ' -> ' + member)
      }
    })
  })
  if (missingMembers.length > 0) {
    throw new Error('策略组成员不存在: ' + missingMembers.join(', '))
  }

  return config
}
