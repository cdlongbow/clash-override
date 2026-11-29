import argparse
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

import merge_override as mo

FIXTURE = """\
const rules = []
const ruleProviders = {}
const allRegionDefinitions = [
  { regex: /港|🇭🇰|hk|hongkong|hong kong/i },
  { regex: /(?!.*aus)(?=.*(美|🇺🇸|us(?!t)|usa|american|united states)).*/i },
  { regex: /日本|🇯🇵|jp|japan/i },
  { regex: /韩|🇰🇷|kr|korea/i },
  { regex: /新加坡|🇸🇬|sg|singapore/i },
  { regex: /中国|🇨🇳|cn|china/i },
  { regex: /台湾|台灣|🇹🇼|tw|taiwan|tai wan/i },
  { regex: /英|🇬🇧|uk|united kingdom|great britain/i },
  { regex: /德国|🇩🇪|de|germany/i },
  { regex: /马来|🇲🇾|my|malaysia/i },
  { regex: /土耳其|🇹🇷|tk|turkey/i },
  { regex: /加拿大|🇨🇦|ca|canada/i },
  { regex: /澳大利亚|🇦🇺|au|australia|sydney/i },
]
const regionDefinitions = allRegionDefinitions
const serviceConfigs = []
const resourceUrls = [
  'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Test.png',
  'https://raw.githubusercontent.com/Hawaiine/Oasisic-Icons/refs/heads/main/icons/Test.png',
  'https://github.com/DustinWin/ruleset_geodata/raw/refs/heads/mihomo-ruleset/applications.list',
  'https://github.com/217heidai/adblockfilters/raw/refs/heads/main/rules/adblockmihomo.mrs',
  'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-bank-jp.mrs',
  'https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip',
]
const _skipIps = ''
const _chinaIpDns = ''
const _chinaDohDns = ''
const _foreignDohDns = ''
const args = {}
let {
  enable = args.enable || true,
  ruleSet = args.ruleSet || 'all',
  regionSet = args.regionSet || 'all',
  interfaceName = args.interfaceName || '',
  excludeHighPercentage = !!args.excludeHighPercentage || false,
  globalRatioLimit = args.globalRatioLimit || 2,
  skipIps = args.skipIps || _skipIps,
  defaultDNS = args.defaultDNS || _chinaIpDns,
  directDNS = args.directDNS || _chinaIpDns,
  chinaDNS = args.chinaDNS || _chinaDohDns,
  foreignDNS = args.foreignDNS || _foreignDohDns,
  dns = args.dns || false,
  sniffer = args.sniffer || false,
  mode = args.mode || '',
  ipv6 = args.ipv6 || false,
  logLevel = args.logLevel || 'error',
  githubProxy = args.githubProxy || '',
} = args

function main(config) {
  if (!enable) return config
  const proxies = config?.proxies || []
  const otherProxies = []
  const regionGroups = {}
  const dnsConfig = {
    listen: '0.0.0.0:1053',
  }
  const ipv6 = false
  const skipIps = []

  config['allow-lan'] = true
  config['bind-address'] = '*'
  config['mode'] = 'rule'
  config['ipv6'] = !!ipv6
  config['external-controller'] = '127.0.0.1:9090'
  config['external-controller-cors'] = {
    'allow-origins': ['*'],
    'allow-private-network': true,
  }
  config['secret'] = 'YaNet'
  config['port'] = 7890
  config['socks-port'] = 7891
  config['mixed-port'] = 7892
  config['redir-port'] = 7893
  config['tproxy-port'] = 7894

  config['tun'] = {
    enable: true,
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
  }

  const proxyCount = proxies.length
  const proxyProviderCount =
    typeof config?.['proxy-providers'] === 'object' ? Object.keys(config['proxy-providers']).length : 0

  config.proxies.push({
    name: '直连',
    type: 'direct',
    udp: true,
    'routing-mark': 5555,
  })

  config.proxies.push({
    name: '拒绝',
    type: 'reject',
    udp: false,
  })

  const generatedRegionGroups = []
  regionDefinitions.forEach((r) => {
    const groupData = regionGroups[r.name]
    if (groupData.proxies.length > 0) {
      generatedRegionGroups.push({
        ...groupBaseOption,
        name: r.name,
        type: 'url-test',
        tolerance: 50,
        icon: r.icon,
        proxies: groupData.proxies,
      })
    }
  })

  if (otherProxies.length > 0) {
    generatedRegionGroups.push({
      ...groupBaseOption,
      name: '其他节点',
      type: 'select',
      proxies: otherProxies,
      icon: 'https://example.com/world.png',
    })
  }

  const functionalGroups = []

  functionalGroups.push({
    name: '默认节点',
    type: 'select',
    proxies: [...regionGroupNames, '其他节点', '直连'].filter((n) => n !== '其他节点' || otherProxies.length > 0),
  })

  if (svc.reject) {
    groupProxies = ['拒绝', '直连', '默认节点']
  } else if (svc.key === 'biliintl' || svc.key === 'bahamut') {
    groupProxies = ['默认节点', '直连', ...regionGroupNames]
  } else {
    groupProxies = ['默认节点', ...regionGroupNames, '直连']
  }

  functionalGroups.push(
    {
      name: '其他外网',
      type: 'select',
      proxies: ['默认节点', '国内网站', ...regionGroupNames],
    }
  )
  config['proxy-groups'] = [...functionalGroups, ...generatedRegionGroups]
  config['rules'] = rules
  config['rule-providers'] = ruleProviders

  return config
}
"""


def test_load_rules(tmp_path: Path):
    path = tmp_path / "rules.yaml"
    path.write_text(
        yaml.safe_dump(
            {"rules": ["DOMAIN-SUFFIX,example.com,DIRECT", "DOMAIN-KEYWORD,dmm,JP日本"]},
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    assert mo.load_rules(path) == [
        "DOMAIN-SUFFIX,example.com,DIRECT",
        "DOMAIN-KEYWORD,dmm,JP日本",
    ]


def test_load_rules_rejects_invalid(tmp_path: Path):
    path = tmp_path / "rules.yaml"
    path.write_text("rules:\n  - bad-rule\n", encoding="utf-8")
    with pytest.raises(mo.MergeError, match="格式无效"):
        mo.load_rules(path)


def test_build_custom_rules_js_preserves_order():
    js = mo.build_custom_rules_js(["DOMAIN-SUFFIX,a.com,DIRECT", "DOMAIN-SUFFIX,b.com,US美国"])
    assert "const customRules = [" in js
    assert "for (let i = customRules.length - 1; i >= 0; i--)" in js
    assert js.index("a.com") < js.index("b.com")


def test_build_custom_rules_js_handles_large_rule_list(tmp_path: Path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    rules = [f"DOMAIN-SUFFIX,r{i}.example,DIRECT" for i in range(20000)]
    js = (
        "const runtimeState = { rules: [], ruleProviders: {} }\n"
        "const ruleProviders = {}\n"
        "const rules = []\n"
        + mo.build_custom_rules_js(rules)
        + "\nconsole.log(JSON.stringify({ count: rules.length, first: rules[0], last: rules[rules.length - 1] }))\n"
    )
    script = tmp_path / "large-rules.js"
    script.write_text(js, encoding="utf-8")
    raw = subprocess.run([node, str(script)], capture_output=True, text=True, check=True).stdout
    result = json.loads(raw.strip().splitlines()[-1])
    assert result == {"count": 20000, "first": rules[0], "last": rules[-1]}


def test_replace_once_requires_single_hit():
    with pytest.raises(mo.MergeError, match="实际 0 次"):
        mo.replace_once("abc", "zzz", "yyy", "missing")
    with pytest.raises(mo.MergeError, match="实际 2 次"):
        mo.replace_once("aba", "a", "x", "dup")
    assert mo.replace_once("abc", "b", "B", "ok") == "aBc"


def test_merge_script_injects_groups_and_rules():
    rules = ["DOMAIN-SUFFIX,example.com,DIRECT"]
    out = mo.merge_script(FIXTURE, rules)
    assert 'const customRules = [\n    "DOMAIN-SUFFIX,example.com,DIRECT"\n  ]' in out
    assert "const usableProxyNames = allProxyNames.filter" in out
    assert "name: '自动选择'" in out
    assert '"name": "日本手动"' in out
    assert "...manualRegionGroupNames, ...regionGroupNames" in out
    assert "autoSelectProxies.length > 0 ? autoSelectProxies" in out
    assert "const autoSelectMax = 80" in out
    assert "fallbackGroups.push" in out
    assert "generatedRegionGroups.push(fallbackGroups[i])" in out
    assert "...(fallbackGroupNames.length > 0 ? ['故障转移'] : [])" in out
    assert out.count("const functionalGroups = []") == 1
    assert "proxies: [...regionGroupNames, '其他节点', '直连']" not in out
    assert "groupProxies = ['默认节点', ...regionGroupNames, '直连']" not in out


def test_merge_script_hardens_security_defaults():
    out = mo.merge_script(FIXTURE, [])
    assert "config['allow-lan'] = config['allow-lan'] ?? false" in out
    assert "config['bind-address'] = config['bind-address'] ??" in out
    assert "config['external-controller'] = config['external-controller'] ??" in out
    assert "config['external-controller-cors'] = config['external-controller-cors'] ??" in out
    assert "'allow-origins': []" in out
    assert "'allow-private-network': false" in out
    assert "config['secret'] = 'YaNet'" not in out
    assert "config['port'] = config['port'] ?? 7890" in out
    assert "enable: false" in out
    assert "...(config.tun && typeof config.tun === 'object' ? config.tun : {})" in out
    assert "listen: '127.0.0.1:1053'" in out


def test_merge_script_fixes_runtime_defaults_and_state():
    out = mo.merge_script(FIXTURE, [])
    assert "enable = args.enable ?? true" in out
    assert "globalRatioLimit = args.globalRatioLimit ?? 2" in out
    assert "dns = args.dns ?? false" in out
    assert "const runtimeState = {" in out
    assert "rules.splice(0, rules.length, ...runtimeState.rules)" in out
    assert "Object.keys(ruleProviders).forEach((key) => delete ruleProviders[key])" in out
    assert "Array.isArray(config.proxies)" in out
    assert "const upsertProxy = (proxy) =>" in out
    assert "规则目标不存在" in out
    assert "策略组成员不存在" in out


def test_merge_script_fails_when_anchor_missing():
    with pytest.raises(mo.MergeError, match="if \\(!enable\\)"):
        mo.merge_script("function main() {}", [])


def test_real_custom_rules_file():
    rules = mo.load_rules(Path(__file__).resolve().parents[1] / "custom_rules.yaml")
    assert len(rules) >= 1
    assert all(r.count(",") >= 2 for r in rules)


def test_download_uses_cache_when_all_urls_fail(tmp_path: Path, monkeypatch):
    cache = tmp_path / "cache.js"
    cache.write_text("function main(config) {}", encoding="utf-8")

    def boom(*_args, **_kwargs):
        raise RuntimeError("offline")

    monkeypatch.setattr(mo.requests, "get", boom)
    script = mo.download_remote(["https://example.invalid/script.js"], cache)
    assert script.text == "function main(config) {}"
    assert script.from_cache is True
    assert script.source == str(cache)


def test_download_rejects_non_script(monkeypatch, tmp_path: Path):
    class FakeResp:
        text = "not a clash script"
        content = b"not a clash script"
        status_code = 200
        headers = {}

        def raise_for_status(self):
            return None

    monkeypatch.setattr(mo.requests, "get", lambda *_args, **_kwargs: FakeResp())
    cache = tmp_path / "cache.js"
    with pytest.raises(mo.MergeError, match="下载远程脚本失败"):
        mo.download_remote(["https://example.invalid/script.js"], cache)


RULE_OK = "DOMAIN-SUFFIX,a.com,DIRECT"


def write_yaml(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_load_rules_rejects_unknown_type(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - " + RULE_OK.replace("DOMAIN", "FOO-TYPE") + "\n")
    with pytest.raises(mo.MergeError, match="类型无效"):
        mo.load_rules(path)


def test_load_rules_accepts_lowercase_type(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - domain-suffix,a.com,DIRECT\n")
    assert mo.load_rules(path) == ["domain-suffix,a.com,DIRECT"]


def test_load_rules_rejects_missing_target(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com\n")
    with pytest.raises(mo.MergeError, match="格式无效"):
        mo.load_rules(path)


def test_load_rules_rejects_empty_fields(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,,DIRECT\n")
    with pytest.raises(mo.MergeError, match="匹配内容为空"):
        mo.load_rules(path)
    path = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,\n")
    with pytest.raises(mo.MergeError, match="策略为空"):
        mo.load_rules(path)


def test_load_rules_accepts_match_without_payload(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - MATCH,其他外网\n")
    assert mo.load_rules(path) == ["MATCH,其他外网"]


def test_load_rules_rejects_match_without_target(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - MATCH,\n")
    with pytest.raises(mo.MergeError, match="策略为空"):
        mo.load_rules(path)


def test_load_rules_rejects_match_with_extra_field(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - MATCH,默认节点,extra\n")
    with pytest.raises(mo.MergeError, match="只能包含类型和策略"):
        mo.load_rules(path)


def test_load_rules_rejects_unknown_extra_option(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点,extra\n")
    with pytest.raises(mo.MergeError, match="仅 IP/GEOIP"):
        mo.load_rules(path)


def test_load_rules_accepts_no_resolve_for_geoip(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - GEOIP,cn,直连,no-resolve\n")
    assert mo.load_rules(path) == ["GEOIP,cn,直连,no-resolve"]


def test_load_rules_rejects_no_resolve_for_domain(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,直连,no-resolve\n")
    with pytest.raises(mo.MergeError, match="仅 IP/GEOIP"):
        mo.load_rules(path)


def test_load_rules_reports_yaml_error(tmp_path: Path):
    path = write_yaml(tmp_path, "rules: [unclosed\n")
    with pytest.raises(mo.MergeError, match="不是合法 YAML"):
        mo.load_rules(path)


def test_load_rules_rejects_non_mapping_document(tmp_path: Path):
    path = write_yaml(tmp_path, "- DOMAIN-SUFFIX,a.com,DIRECT\n")
    with pytest.raises(mo.MergeError, match="顶层必须是键值映射"):
        mo.load_rules(path)


def test_load_rule_config_reads_allowed_policies(tmp_path: Path):
    path = write_yaml(
        tmp_path,
        "rules:\n  - DOMAIN-SUFFIX,a.com,My-Node\nallowed_policies:\n  - My-Node\n",
    )
    config = mo.load_rule_config(path)
    assert config.rules == ["DOMAIN-SUFFIX,a.com,My-Node"]
    assert config.allowed_policies == frozenset({"My-Node"})


def test_load_rule_config_rejects_bad_allowed_policies(tmp_path: Path):
    text = "rules:\n  - " + RULE_OK + "\nallowed_policies:\n  a: 1\n"
    path = write_yaml(tmp_path, text)
    with pytest.raises(mo.MergeError, match="allowed_policies 必须是字符串列表"):
        mo.load_rule_config(path)


def test_rule_target_position_depends_on_type():
    assert mo.rule_target("IP-CIDR,1.2.3.4/32,自动选择,no-resolve") == "自动选择"
    assert mo.rule_target("MATCH,其他外网") == "其他外网"


def test_validate_rule_targets_accepts_script_policies():
    merged = mo.merge_script(FIXTURE, ["DOMAIN-SUFFIX,a.com,默认节点"])
    mo.validate_rule_targets(
        merged,
        [
            "DOMAIN-SUFFIX,a.com,默认节点",
            "DOMAIN-SUFFIX,b.com,自动选择",
            "DOMAIN-SUFFIX,c.com,故障转移-默认节点",
            "DOMAIN-SUFFIX,d.com,DIRECT",
            "IP-CIDR,1.1.1.1/32,其他外网,no-resolve",
        ],
        set(),
    )


def test_validate_rule_targets_rejects_unknown_policy():
    merged = mo.merge_script(FIXTURE, [])
    with pytest.raises(mo.MergeError, match="US美国"):
        mo.validate_rule_targets(merged, ["DOMAIN-SUFFIX,a.com,US美国"], set())


def test_validate_rule_targets_reports_every_missing_policy_once():
    merged = mo.merge_script(FIXTURE, [])
    with pytest.raises(mo.MergeError, match="未知策略") as exc:
        mo.validate_rule_targets(
            merged,
            [
                "DOMAIN-SUFFIX,a.com,不存在A",
                "DOMAIN-SUFFIX,b.com,不存在A",
                "DOMAIN-SUFFIX,c.com,不存在B",
            ],
            set(),
        )
    message = str(exc.value)
    assert message.count("不存在A") == 2
    assert "不存在B" in message


def test_validate_rule_targets_honours_extra_allowed():
    merged = mo.merge_script(FIXTURE, [])
    mo.validate_rule_targets(
        merged,
        ["DOMAIN-SUFFIX,a.com,My-Node"],
        {"My-Node"},
    )


def run_offline_main(tmp_path: Path, rules_text: str, output: Path) -> int:
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(tmp_path, rules_text)
    return mo.main(
        ["--offline", "--rules", str(rules), "--cache", str(cache), "--output", str(output)]
    )


def test_main_offline_writes_validated_output(tmp_path: Path):
    output = tmp_path / "out.js"
    code = run_offline_main(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n", output)
    assert code == 0
    text = output.read_text(encoding="utf-8")
    assert "DOMAIN-SUFFIX,a.com,默认节点" in text
    assert "name: '自动选择'" in text


def test_main_check_detects_drift_without_writing(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n")
    output = tmp_path / "out.js"
    output.write_text("stale", encoding="utf-8")
    code = mo.main(
        [
            "--offline",
            "--check",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
        ]
    )
    assert code == 1
    assert output.read_text(encoding="utf-8") == "stale"


def test_main_check_passes_when_artifact_is_current(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rule_text = "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n"
    rules = write_yaml(tmp_path, rule_text)
    output = tmp_path / "out.js"
    output.write_text(
        mo.merge_script(FIXTURE, ["DOMAIN-SUFFIX,a.com,默认节点"]),
        encoding="utf-8",
    )
    code = mo.main(
        [
            "--offline",
            "--check",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
        ]
    )
    assert code == 0


def test_main_check_requires_existing_output(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n")
    output = tmp_path / "missing.js"
    code = mo.main(
        [
            "--offline",
            "--check",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
        ]
    )
    assert code == 1
    assert not output.exists()


def test_main_fails_on_unknown_policy(tmp_path: Path):
    output = tmp_path / "out.js"
    code = run_offline_main(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,不存在的组\n", output)
    assert code == 1
    assert not output.exists()


def test_main_allow_policy_flag(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,My-Node\n")
    output = tmp_path / "out.js"
    code = mo.main(
        [
            "--offline",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
            "--allow-policy",
            "My-Node",
        ]
    )
    assert code == 0
    assert output.exists()


def test_main_skip_policy_check(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,My-Node\n")
    output = tmp_path / "out.js"
    code = mo.main(
        [
            "--offline",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
            "--skip-policy-check",
        ]
    )
    assert code == 0
    assert output.exists()


def test_main_reports_unwritable_output(tmp_path: Path):
    output = tmp_path / "missing-dir" / "out.js"
    code = run_offline_main(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n", output)
    assert code == 1


def test_main_reports_missing_rules_file(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    code = mo.main(
        [
            "--offline",
            "--rules",
            str(tmp_path / "nope.yaml"),
            "--cache",
            str(cache),
            "--output",
            str(tmp_path / "out.js"),
        ]
    )
    assert code == 1


class ScriptResp:
    def __init__(self, text: str, content: bytes | None = None, status_code: int = 200, headers: dict | None = None):
        self.text = text
        self.content = content if content is not None else text.encode("utf-8")
        self.status_code = status_code
        self.headers = headers or {}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


SCRIPT_BODY = "function main(config) {\n  return config\n}\n"


def test_build_custom_rules_js_handles_empty_rules():
    assert "自定义优先规则：无" in mo.build_custom_rules_js([])


def test_download_returns_digest_and_writes_cache(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    cache = tmp_path / "cache.js"
    script = mo.download_remote(["https://example.invalid/a.js"], cache)
    assert script.sha256 == mo.sha256_of(SCRIPT_BODY)
    assert script.from_cache is False
    assert script.source == "https://example.invalid/a.js"
    assert cache.read_text(encoding="utf-8") == SCRIPT_BODY


def test_download_can_skip_cache_write(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    cache = tmp_path / "cache.js"
    script = mo.download_remote(["https://example.invalid/a.js"], cache, write_cache=False)
    assert script.text == SCRIPT_BODY
    assert not cache.exists()


def test_download_hashes_raw_bytes(monkeypatch, tmp_path: Path):
    content = (SCRIPT_BODY + "\n// 中文\n").encode("utf-8")
    monkeypatch.setattr(
        mo.requests,
        "get",
        lambda *_a, **_k: ScriptResp(content.decode("utf-8"), content=content),
    )
    script = mo.download_remote(["https://example.invalid/a.js"], tmp_path / "cache.js")
    assert script.sha256 == mo.sha256_bytes(content)


def test_download_rejects_oversized_content(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo, "MAX_SCRIPT_BYTES", 8)
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    with pytest.raises(mo.MergeError, match="内容超过"):
        mo.download_remote(["https://example.invalid/a.js"], tmp_path / "cache.js")


def test_download_rejects_invalid_utf8(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        mo.requests,
        "get",
        lambda *_a, **_k: ScriptResp("", content=b"\xff\xfe"),
    )
    with pytest.raises(mo.MergeError, match="不是合法 UTF-8"):
        mo.download_remote(["https://example.invalid/a.js"], tmp_path / "cache.js")


def test_download_requires_pin_when_requested(tmp_path: Path):
    with pytest.raises(mo.MergeError, match="require-sha256"):
        mo.download_remote(
            ["https://example.invalid/a.js"],
            tmp_path / "cache.js",
            require_sha256=True,
        )


def test_atomic_write_text_replaces_file_and_cleans_temp(tmp_path: Path):
    path = tmp_path / "out.js"
    path.write_text("old", encoding="utf-8")
    mo.atomic_write_text(path, "new")
    assert path.read_text(encoding="utf-8") == "new"
    assert list(tmp_path.iterdir()) == [path]


def test_atomic_write_failure_keeps_existing_file(monkeypatch, tmp_path: Path):
    path = tmp_path / "out.js"
    path.write_text("old", encoding="utf-8")

    def fail(*_args, **_kwargs):
        raise OSError("boom")

    monkeypatch.setattr(mo.os, "replace", fail)
    with pytest.raises(OSError, match="boom"):
        mo.atomic_write_text(path, "new")
    assert path.read_text(encoding="utf-8") == "old"
    assert list(tmp_path.iterdir()) == [path]


def test_download_separates_content_failure(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp("nope"))
    with pytest.raises(mo.MergeError, match="内容校验失败") as exc:
        mo.download_remote(["https://example.invalid/a.js"], tmp_path / "cache.js")
    assert "网络失败" not in str(exc.value)


def test_download_accepts_pinned_sha256(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    script = mo.download_remote(
        ["https://example.invalid/a.js"],
        tmp_path / "cache.js",
        expected_sha256={mo.sha256_of(SCRIPT_BODY).upper()},
    )
    assert script.sha256 == mo.sha256_of(SCRIPT_BODY)


def test_download_rejects_unpinned_sha256(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    with pytest.raises(mo.MergeError, match="sha256") as exc:
        mo.download_remote(
            ["https://example.invalid/a.js"],
            tmp_path / "cache.js",
            expected_sha256={"0" * 64},
        )
    assert "内容校验失败" in str(exc.value)


def test_cached_script_rejects_corrupted_cache(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text("console.log(1)\n", encoding="utf-8")
    with pytest.raises(mo.MergeError, match="缓存文件缺少"):
        mo.load_cached_script(cache, set())


def test_cached_script_rejects_sha_mismatch(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(SCRIPT_BODY, encoding="utf-8")
    with pytest.raises(mo.MergeError, match="与期望值不符"):
        mo.load_cached_script(cache, {"0" * 64})


def test_load_rule_config_parses_new_keys(tmp_path: Path):
    digest = "ab" * 32
    text = (
        "rules:\n  - " + RULE_OK + "\nauto_select_max: 30\nexpected_sha256:\n  - " + digest + "\n"
    )
    config = mo.load_rule_config(write_yaml(tmp_path, text))
    assert config.auto_select_max == 30
    assert config.expected_sha256 == frozenset({"ab" * 32})


def test_load_rule_config_rejects_bad_auto_select_max(tmp_path: Path):
    text = "rules:\n  - " + RULE_OK + "\nauto_select_max: -1\n"
    with pytest.raises(mo.MergeError, match="auto_select_max"):
        mo.load_rule_config(write_yaml(tmp_path, text))


def test_load_rule_config_rejects_bad_expected_sha256(tmp_path: Path):
    text = "rules:\n  - " + RULE_OK + "\nexpected_sha256:\n  - not-hex\n"
    with pytest.raises(mo.MergeError, match="sha256（64 位十六进制）"):
        mo.load_rule_config(write_yaml(tmp_path, text))


def test_merge_script_renders_auto_select_limit():
    limited = mo.merge_script(FIXTURE, [], mo.MergeOptions(auto_select_max=12))
    assert "const autoSelectMax = 12" in limited
    assert "const autoSelectMax = 80" not in limited


def test_auto_select_sampling_and_proxy_exclusion():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    r1 = [f"R1 node {i}" for i in range(1, 61)]
    r2 = [f"R2 node {i}" for i in range(1, 41)]
    options = mo.MergeOptions(auto_select_max=20)
    js = (
        "const groupBaseOption = {}\n"
        "const providerNames = []\n"
        "const useAllProviders = false\n"
        "const regionGroups = { R1: { proxies: "
        + json.dumps(r1 + ["\u76f4\u8fde|\u53cc\u7ebf"], ensure_ascii=False)
        + " }, R2: { proxies: "
        + json.dumps(r2, ensure_ascii=False)
        + " } }\n"
        "const otherProxies = "
        + json.dumps(
            ["Extra-1", "\u76f4\u8fde|\u4ec5IPv4", "Gateway Ad"], ensure_ascii=False
        )
        + "\n"
        "const proxies = "
        + json.dumps(
            [
                {"name": "\u76f4\u8fde|\u53cc\u7ebf", "type": "vless"},
                {"name": "\u76f4\u8fde|\u4ec5IPv4", "type": "vless"},
                {"name": "Gateway Ad", "type": "direct"},
            ],
            ensure_ascii=False,
        )
        + "\n"
        + mo.render_all_proxy_names_js(options)
        + "\n"
        + mo.render_functional_groups_js(options)
        + "\nconsole.log(JSON.stringify({ auto: autoSelectProxies, other: otherNodeNames }))\n"
    )
    raw = subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout
    picked = json.loads(raw.strip().splitlines()[-1])
    auto = picked["auto"]
    assert len(auto) == 20
    assert len([n for n in auto if n.startswith("R1")]) >= 8
    assert len([n for n in auto if n.startswith("R2")]) >= 8
    assert all("\u76f4\u8fde" not in n for n in auto)
    assert picked["other"] == ["Extra-1"]


def test_region_groups_use_filtered_members():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    options = mo.MergeOptions()
    region_nodes = ["Keep", "Direct Ad", "CN Node", "未知节点"]
    other_nodes = ["Other Keep", "Direct Other", "CN Other"]
    js = (
        "const groupBaseOption = {}\n"
        "const regionGroups = { R1: { proxies: "
        + json.dumps(region_nodes, ensure_ascii=False)
        + " } }\n"
        "const regionDefinitions = [{ name: 'R1', icon: 'r1' }]\n"
        "const otherProxies = "
        + json.dumps(other_nodes, ensure_ascii=False)
        + "\n"
        "const proxies = "
        + json.dumps(
            [
                {"name": "Keep", "type": "ss"},
                {"name": "Direct Ad", "type": "ss"},
                {"name": "CN Node", "type": "ss"},
                {"name": "未知节点", "type": "ss"},
                {"name": "Other Keep", "type": "ss"},
                {"name": "Direct Other", "type": "ss"},
                {"name": "CN Other", "type": "ss"},
            ],
            ensure_ascii=False,
        )
        + "\n"
        + mo.render_all_proxy_names_js(options)
        + "\n"
        + mo.REGION_GROUP_NEW
        + "\nconsole.log(JSON.stringify({ groups: generatedRegionGroups, other: otherNodeNames }))\n"
    )
    raw = subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout
    result = json.loads(raw.strip().splitlines()[-1])
    assert result["groups"][0]["proxies"] == ["Keep"]
    assert result["other"] == ["Other Keep"]


def test_merge_script_hardens_region_matching():
    out = mo.merge_script(FIXTURE, [])
    assert "const excludedProxyNames = Object.create(null)" in out
    assert "const regionProxyNames = groupData.proxies.filter(isUsableProxyName)" in out
    assert r"(?:^|[^a-z0-9])(?:de|germany)(?:[^a-z0-9]|$)" in out
    assert r"(?:^|[^a-z0-9])(?:us|usa|american|united states)(?:[^a-z0-9]|$)" in out
    assert "/德国|🇩🇪|de|germany/i" not in out


def test_merge_script_pins_resource_urls():
    out = mo.merge_script(FIXTURE, [])
    assert "Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/" in out
    assert "Oasisic-Icons/f0f3bc2a44616885682ee5f0e5921540b964e2d8/" in out
    assert "ruleset_geodata/raw/643fe502f4f25a27ac5f7349b88e886d525819e9/" in out
    assert "adblockfilters/raw/2936f021d2dcaefa8b17f149f58c2ffad87ef632/" in out
    assert "meta-rules-dat/392a6fcbabfda5d4d4e3948e723aa29f312ba926/geo/geosite/category-bank-jp.mrs" in out
    assert "zashboard/releases/download/v3.30.0/dist.zip" in out
    assert "Koolson/Qure/master/" not in out
    assert "Oasisic-Icons/refs/heads/main/" not in out
    assert "ruleset_geodata/raw/refs/heads/mihomo-ruleset/" not in out
    assert "adblockfilters/raw/refs/heads/main/" not in out
    assert "meta-rules-dat/meta/geo/geosite/category-bank-jp.mrs" not in out
    assert "zashboard/releases/latest/download/dist.zip" not in out


def test_manual_japan_group_tracks_japan_members():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    template = mo.render_functional_groups_js(mo.MergeOptions())

    def run(groups):
        js = (
            "const groupBaseOption = {}\n"
            "const providerNames = []\n"
            "const useAllProviders = false\n"
            "const usableProxyNames = []\n"
            "const generatedRegionGroups = "
            + json.dumps(groups, ensure_ascii=False)
            + "\n"
            + template
            + "\nconsole.log(JSON.stringify(functionalGroups))\n"
        )
        raw = subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout
        return {group["name"]: group for group in json.loads(raw.strip().splitlines()[-1])}

    japan_nodes = ["JP 1", "JP 2"]
    groups = run(
        [
            {"name": "JP日本", "type": "url-test", "proxies": japan_nodes, "icon": "jp"},
            {"name": "US美国", "type": "url-test", "proxies": ["US 1", "US 2"], "icon": "us"},
        ]
    )
    assert groups["日本手动"]["type"] == "select"
    assert groups["日本手动"]["proxies"] == japan_nodes
    assert "故障转移-日本手动" not in groups

    without_japan = run(
        [{"name": "US美国", "type": "url-test", "proxies": ["US 1", "US 2"], "icon": "us"}]
    )
    assert "日本手动" not in without_japan


def test_assert_unique_policy_names_rejects_duplicate():
    script = "name: '默认节点',\nname: '默认节点',\nname: '其他外网',"
    with pytest.raises(mo.MergeError, match="重复的策略名"):
        mo.assert_unique_policy_names(script)
    mo.assert_unique_policy_names("name: '默认节点',\nname: '其他外网',")


def test_main_cli_auto_select_max_overrides_yaml(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(tmp_path, "rules:\n  - " + RULE_OK + "\nauto_select_max: 30\n")
    output = tmp_path / "out.js"
    code = mo.main(
        [
            "--offline",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
            "--auto-select-max",
            "0",
        ]
    )
    assert code == 0
    assert "const autoSelectMax = 0" in output.read_text(encoding="utf-8")


def test_load_rule_config_parses_group_and_drop_options(tmp_path: Path):
    text = (
        "rules:\n  - "
        + RULE_OK
        + "\nother_group_type: select\ndrop_proxy_types:\n  - Dumb\ndrop_name_tokens:\n  - AD\n"
    )
    config = mo.load_rule_config(write_yaml(tmp_path, text))
    assert config.other_group_type == "select"
    assert config.drop_proxy_types == ("dumb",)
    assert config.drop_name_tokens == ("ad",)


def test_load_rule_config_rejects_bad_other_group_type(tmp_path: Path):
    text = "rules:\n  - " + RULE_OK + "\nother_group_type: fallback\n"
    with pytest.raises(mo.MergeError, match="other_group_type"):
        mo.load_rule_config(write_yaml(tmp_path, text))


def test_load_rule_config_parses_manual_regions(tmp_path: Path):
    path = write_yaml(
        tmp_path,
        "rules:\n  - "
        + RULE_OK
        + "\nmanual_regions:\n  JP:\n    source: JP日本\n    name: 日本手动\n  US:\n    source: US美国\n    name: 美国手动\n",
    )
    config = mo.load_rule_config(path)
    assert config.manual_regions == (("JP日本", "日本手动"), ("US美国", "美国手动"))


def test_load_rule_config_rejects_duplicate_manual_names(tmp_path: Path):
    path = write_yaml(
        tmp_path,
        "rules:\n  - "
        + RULE_OK
        + "\nmanual_regions:\n  JP:\n    source: JP日本\n    name: 手动\n  US:\n    source: US美国\n    name: 手动\n",
    )
    with pytest.raises(mo.MergeError, match="重名"):
        mo.load_rule_config(path)


def test_load_rule_config_rejects_unknown_field(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - " + RULE_OK + "\nunknown_option: true\n")
    with pytest.raises(mo.MergeError, match="未知配置字段"):
        mo.load_rule_config(path)


def test_manual_regions_can_be_disabled(tmp_path: Path):
    path = write_yaml(tmp_path, "rules:\n  - " + RULE_OK + "\nmanual_regions: {}\n")
    config = mo.load_rule_config(path)
    options = mo.build_merge_options(
        argparse.Namespace(auto_select_max=None, other_group_type=None),
        config,
    )
    assert options.manual_regions == ()


def test_merge_script_renders_custom_manual_regions():
    options = mo.MergeOptions(
        manual_regions=(("JP日本", "日本手动"), ("US美国", "美国手动"))
    )
    out = mo.merge_script(FIXTURE, [], options)
    assert '"source": "JP日本"' in out
    assert '"name": "日本手动"' in out
    assert '"source": "US美国"' in out
    assert '"name": "美国手动"' in out
    assert "manualRegionGroups.forEach" in out


def test_other_group_type_select_keeps_manual_choice():
    merged = mo.merge_script(FIXTURE, [], mo.MergeOptions(other_group_type="select"))
    assert "      type: 'select',\n      proxies: otherNodeNames," in merged
    assert "tolerance: 50,\n      proxies: otherNodeNames," not in merged


def test_other_group_type_url_test_by_default():
    merged = mo.merge_script(FIXTURE, [])
    assert "      type: 'url-test',\n      tolerance: 50,\n      proxies: otherNodeNames," in merged


def test_merge_script_renders_provider_use():
    merged = mo.merge_script(FIXTURE, [])
    assert "const useAllProviders = proxyCount === 0 && proxyProviderCount > 0" in merged
    assert "...(useAllProviders ? { use: providerNames } : {})" in merged
    assert "(otherNodeNames.length > 0 || useAllProviders)" in merged


def test_other_nodes_get_failover_group():
    merged = mo.merge_script(FIXTURE, [])
    assert "if (Array.isArray(g.proxies) && g.proxies.length > 1) {" in merged
    assert "otherProxies.length > 0" not in merged


def test_online_print_hash_does_not_write_cache(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    cache = tmp_path / "cache.js"
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n")
    output = tmp_path / "out.js"
    code = mo.main(
        [
            "--print-hash",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
        ]
    )
    assert code == 0
    assert not cache.exists()
    assert not output.exists()
    assert mo.sha256_of(SCRIPT_BODY) in capsys.readouterr().out


def test_print_hash_ignores_invalid_rules(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    rules = write_yaml(tmp_path, "rules: [unclosed\n")
    code = mo.main(
        [
            "--print-hash",
            "--rules",
            str(rules),
            "--cache",
            str(tmp_path / "cache.js"),
            "--output",
            str(tmp_path / "out.js"),
        ]
    )
    assert code == 0


def test_failed_merge_keeps_existing_cache(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        mo.requests,
        "get",
        lambda *_a, **_k: ScriptResp("function main(config) {}"),
    )
    cache = tmp_path / "cache.js"
    cache.write_text("old-cache", encoding="utf-8")
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n")
    output = tmp_path / "out.js"
    code = mo.main(
        [
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
        ]
    )
    assert code == 1
    assert cache.read_text(encoding="utf-8") == "old-cache"
    assert not output.exists()


def test_main_rejects_shared_output_and_cache(tmp_path: Path):
    shared = tmp_path / "shared.js"
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n")
    code = mo.main(
        [
            "--offline",
            "--rules",
            str(rules),
            "--cache",
            str(shared),
            "--output",
            str(shared),
        ]
    )
    assert code == 1
    assert not shared.exists()


def test_main_print_hash_writes_nothing(tmp_path: Path, capsys):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\n")
    output = tmp_path / "out.js"
    code = mo.main(
        [
            "--offline",
            "--print-hash",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
        ]
    )
    assert code == 0
    assert not output.exists()
    printed = capsys.readouterr().out
    assert mo.sha256_of(FIXTURE) in printed
    assert "没有生成也没有改动任何文件" in printed


def test_print_hash_ignores_existing_pin(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(FIXTURE, encoding="utf-8")
    rules = write_yaml(
        tmp_path, "rules:\n  - DOMAIN-SUFFIX,a.com,默认节点\nexpected_sha256:\n  - '" + "0" * 64 + "'\n"
    )
    output = tmp_path / "out.js"
    code = mo.main(
        [
            "--offline",
            "--print-hash",
            "--rules",
            str(rules),
            "--cache",
            str(cache),
            "--output",
            str(output),
        ]
    )
    assert code == 0
    assert not output.exists()


def test_pin_mismatch_hint_mentions_refresh(tmp_path: Path):
    cache = tmp_path / "cache.js"
    cache.write_text(SCRIPT_BODY, encoding="utf-8")
    with pytest.raises(mo.MergeError) as exc:
        mo.load_cached_script(cache, {"0" * 64})
    assert "--print-hash" in str(exc.value)
    assert "expected_sha256" in str(exc.value)


def test_download_pin_mismatch_hint_mentions_refresh(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(mo.requests, "get", lambda *_a, **_k: ScriptResp(SCRIPT_BODY))
    with pytest.raises(mo.MergeError) as exc:
        mo.download_remote(
            ["https://example.invalid/a.js"],
            tmp_path / "cache.js",
            expected_sha256={"0" * 64},
        )
    assert "--print-hash" in str(exc.value)
