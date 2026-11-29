import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import merge_override as mo

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "my_merged_override.js"

HARNESS = """
import { readFileSync } from 'fs'
const src = readFileSync(process.env.ARTIFACT_PATH, 'utf8')
const names = []
const seed = [['HK', 3], ['US', 120], ['JP', 4]]
for (const [label, count] of seed) {
  for (let i = 1; i <= count; i++) names.push(label + ' node ' + i + ' | x1.5')
}
for (let i = 1; i <= 5; i++) names.push('Fallback-' + i)
const config = {
  proxies: names.map((name) => ({ name, type: 'ss', server: '127.0.0.1', port: 1, uuid: 'u' })),
  rules: [],
  'proxy-groups': [],
  'proxy-providers': {},
}
const main = new Function('args', 'return (function(){' + src + '\\nreturn main})()')({})
const out = main(config)
const groups = (out['proxy-groups'] || []).map((g) => ({
  name: g.name,
  type: g.type,
  proxyCount: Array.isArray(g.proxies) ? g.proxies.length : 0,
  members: g.proxies,
}))
const security = {
  allowLan: out['allow-lan'],
  bindAddress: out['bind-address'],
  controller: out['external-controller'],
  cors: out['external-controller-cors'],
  secret: out.secret ?? null,
  tunEnabled: out.tun?.enable,
  dnsListen: out.dns?.listen,
}
console.log(JSON.stringify({ groups, rules: out.rules, security }))
"""

RUNTIME_HARNESS = """
import { readFileSync } from 'fs'
const src = readFileSync(process.env.ARTIFACT_PATH, 'utf8')
const loadMain = (args = {}) => new Function('$arguments', 'return (function(){' + src + '\\nreturn main})()')(args)
const makeConfig = (names) => ({
  proxies: names.map((name) => ({ name, type: 'ss', server: '127.0.0.1', port: 1, uuid: 'u' })),
  rules: [],
  'proxy-groups': [],
  'proxy-providers': {},
})

const disabledConfig = makeConfig(['JP node 1 | x1.0'])
const disabledBefore = JSON.stringify(disabledConfig)
const disabledOut = loadMain({ enable: false })(disabledConfig)
const disableUnchanged = JSON.stringify(disabledOut) === disabledBefore

const repeatedConfig = makeConfig(['JP node 1 | x1.0', 'JP node 2 | x1.0'])
const repeatedMain = loadMain({})
const first = JSON.stringify(repeatedMain(repeatedConfig))
const second = JSON.stringify(repeatedMain(repeatedConfig))
const idempotent = first === second

const providerConfig = {
  proxies: [],
  rules: [],
  'proxy-groups': [],
  'proxy-providers': { test: { type: 'http', url: 'https://example.com/nodes', path: './nodes.yaml' } },
}
let providerOk = true
let providerError = ''
try {
  loadMain({})(providerConfig)
} catch (error) {
  providerOk = false
  providerError = String(error)
}
const providerGroups = providerConfig['proxy-groups'] || []
const providerAutoUse = (providerGroups.find((group) => group.name === '自动选择') || {}).use || []
const providerOtherUse = (providerGroups.find((group) => group.name === '其他节点') || {}).use || []

const ratioConfig = makeConfig(['JP high | x1.5'])
loadMain({ globalRatioLimit: 0 })(ratioConfig)
const japanGroup = ratioConfig['proxy-groups'].find((group) => group.name === 'JP日本')
const ratioExcluded = !japanGroup || !japanGroup.proxies.includes('JP high | x1.5')

const duplicateConfig = makeConfig(['JP dup | x1.0', 'JP dup | x1.0'])
let duplicateError = ''
try {
  loadMain({})(duplicateConfig)
} catch (error) {
  duplicateError = String(error)
}

const specialConfig = makeConfig(['__proto__', 'constructor'])
loadMain({})(specialConfig)
const specialGroup = (specialConfig['proxy-groups'] || []).find((group) => group.name === '其他节点') || {}
const specialOk = ['__proto__', 'constructor'].every((name) => (specialGroup.proxies || []).includes(name))

const filteredConfig = makeConfig(['直连|双线', 'DIRECT entrance'])
filteredConfig.proxies[0].type = 'vless'
filteredConfig.proxies[1].type = 'direct'
let filteredOk = true
try {
  loadMain({})(filteredConfig)
} catch (error) {
  filteredOk = false
}

const emptyConfig = makeConfig([])
let emptyError = ''
try {
  loadMain({})(emptyConfig)
} catch (error) {
  emptyError = String(error)
}

const badSrc = src.replace('const customRules = [', 'const customRules = ["DOMAIN-SUFFIX,invalid.example,不存在的组",')
const badMain = new Function('$arguments', 'return (function(){' + badSrc + '\\nreturn main})()')({})
let missingTargetError = ''
try {
  badMain(makeConfig(['JP node 1 | x1.0']))
} catch (error) {
  missingTargetError = String(error)
}

console.log(JSON.stringify({ disableUnchanged, idempotent, providerOk, providerError, providerAutoUse, providerOtherUse, ratioExcluded, duplicateError, specialOk, filteredOk, emptyError, missingTargetError }))
"""


@pytest.fixture(scope="module")
def artifact_summary() -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node 不可用，跳过产物冒烟")
    if not ARTIFACT.exists():
        pytest.skip(f"缺少产物文件: {ARTIFACT}")
    proc = subprocess.run(
        [node, "-e", HARNESS],
        capture_output=True,
        text=True,
        env={"ARTIFACT_PATH": str(ARTIFACT), "PATH": "/usr/bin:/bin"},
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="module")
def runtime_summary() -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node 不可用，跳过运行时契约测试")
    proc = subprocess.run(
        [node, "-e", RUNTIME_HARNESS],
        capture_output=True,
        text=True,
        env={"ARTIFACT_PATH": str(ARTIFACT), "PATH": "/usr/bin:/bin"},
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_artifact_runtime_contracts(runtime_summary: dict):
    assert runtime_summary["disableUnchanged"] is True
    assert runtime_summary["idempotent"] is True
    assert runtime_summary["providerOk"] is True, runtime_summary["providerError"]
    assert runtime_summary["providerAutoUse"] == ["test"]
    assert runtime_summary["providerOtherUse"] == ["test"]
    assert runtime_summary["ratioExcluded"] is True
    assert "策略组或代理名重复" in runtime_summary["duplicateError"]
    assert runtime_summary["specialOk"] is True
    assert runtime_summary["filteredOk"] is True
    assert "未找到任何代理" in runtime_summary["emptyError"]
    assert "规则目标不存在: 不存在的组" in runtime_summary["missingTargetError"]


def test_artifact_runs_and_keeps_custom_rules_first(artifact_summary: dict):
    rules = mo.load_rules(ROOT / "custom_rules.yaml")
    head = artifact_summary["rules"][: len(rules)]
    tail = artifact_summary["rules"][len(rules) :]
    assert head == rules
    assert tail[-1].startswith("MATCH,")


def test_artifact_groups_are_unique_and_capped(artifact_summary: dict):
    groups = artifact_summary["groups"]
    names = [g["name"] for g in groups]
    assert len(names) == len(set(names))

    auto_name = re.search(
        r"name: '([^']+)',\n    type: 'url-test',\n    tolerance: 50",
        mo.FUNCTIONAL_GROUPS_NEW,
    ).group(1)
    auto = [g for g in groups if g["name"] == auto_name]
    assert len(auto) == 1
    assert auto[0]["proxyCount"] <= mo.DEFAULT_AUTO_SELECT_MAX

    failover_subs = [name for name in names if name.startswith(mo.FAILOVER_PREFIX)]
    assert len(failover_subs) >= 2
    assert len([g for g in groups if g["type"] == "fallback"]) == len(failover_subs)


def test_artifact_security_defaults_are_restrictive(artifact_summary: dict):
    security = artifact_summary["security"]
    assert security["allowLan"] is False
    assert security["bindAddress"] == "127.0.0.1"
    assert security["controller"] == "127.0.0.1:9090"
    assert security["cors"] == {"allow-origins": [], "allow-private-network": False}
    assert security["secret"] is None
    assert security["tunEnabled"] is False
    assert security["dnsListen"] == "127.0.0.1:1053"
    source = ARTIFACT.read_text(encoding="utf-8")
    assert "config['secret'] = 'YaNet'" not in source
    assert "'allow-origins': ['*']" not in source


def test_artifact_manual_japan_group_matches_auto_group(artifact_summary: dict):
    by_name = {group["name"]: group for group in artifact_summary["groups"]}
    japan = by_name["JP日本"]
    manual = by_name["日本手动"]
    assert japan["type"] == "url-test"
    assert manual["type"] == "select"
    assert manual["members"] == japan["members"]
    assert "日本手动" in by_name["默认节点"]["members"]


def test_artifact_other_group_is_urls_test_and_cleaned(artifact_summary: dict):
    source = ARTIFACT.read_text(encoding="utf-8")
    assert "proxies: otherNodeNames," in source
    assert "proxies: otherProxies," not in source
    assert "const otherNodeNames =" in source
    assert "const excludedProxyNames = Object.create(null)" in source
    groups = artifact_summary["groups"]
    by_name = {g["name"]: g for g in groups}
    failover_subs = [n for n in by_name if n.startswith(mo.FAILOVER_PREFIX)]
    assert len(failover_subs) == len([g for g in groups if g["type"] == "fallback"])
    url_tests = [n for n, g in by_name.items() if g["type"] == "url-test"]
    assert len(url_tests) >= 2
