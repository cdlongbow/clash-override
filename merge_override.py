#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urljoin, urlparse

import requests
import yaml

ROOT = Path(__file__).resolve().parent
DEFAULT_RULES = ROOT / "custom_rules.yaml"
DEFAULT_OUTPUT = ROOT / "my_merged_override.js"
CACHE_PATH = ROOT / ".yanet_cache.js"
RESOURCE_PINS_PATH = ROOT / "resource_pins.json"

REMOTE_URLS = [
    "https://fastly.jsdelivr.net/gh/dahaha-365/YaNet@main/Mihomo/global_script.js",
    "https://cdn.jsdelivr.net/gh/dahaha-365/YaNet@main/Mihomo/global_script.js",
    "https://gcore.jsdelivr.net/gh/dahaha-365/YaNet@main/Mihomo/global_script.js",
    "https://raw.githubusercontent.com/dahaha-365/YaNet/main/Mihomo/global_script.js",
]

ENABLE_PATTERN = re.compile(r"(if\s*\(!enable\)\s*return\s+config\s*;?\s*\n)")
REQUEST_HEADERS = {"User-Agent": "clash-override/1.1"}
REQUEST_TIMEOUT = 15
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5

MATCH_TYPES = frozenset({"MATCH", "FINAL"})
NO_RESOLVE_TYPES = frozenset(
    {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "SRC-IP-CIDR6", "GEOIP"}
)
RULE_TYPES = frozenset(
    {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-REGEX",
        "GEOSITE",
        "GEOIP",
        "IP-CIDR",
        "IP-CIDR6",
        "SRC-IP-CIDR",
        "SRC-IP-CIDR6",
        "IP-SUFFIX",
        "DST-PORT",
        "SRC-PORT",
        "PROCESS",
        "PROCESS-NAME",
        "RULE-SET",
        "NETWORK",
        "IN-TYPE",
        "UID",
        "SUB-RULE",
        *MATCH_TYPES,
    }
)
TYPE_HINTS = "DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / GEOSITE / GEOIP / IP-CIDR / MATCH"
BUILTIN_POLICIES = frozenset(
    {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"}
)
FAILOVER_PREFIX = "故障转移-"
SCRIPT_MARKER = "function main(config)"
CACHE_WARN_DAYS = 7
SHA256_PATTERN = re.compile(r"[0-9a-fA-F]{64}")
DEFAULT_DROP_PROXY_TYPES = ('direct', 'reject', 'reject-drop', 'pass', 'compatible')
DEFAULT_DROP_NAME_TOKENS = (
    '\u76f4\u8fde',
    '\u62d2\u7edd',
    '\u653e\u884c',
    '\u5c4f\u853d',
    '\u62e6\u622a',
    'direct',
    'reject',
    'pass',
    'compatible',
)
OTHER_GROUP_TYPES = ('url-test', 'select')
DEFAULT_MANUAL_REGIONS = (("JP日本", "日本手动"),)
KNOWN_CONFIG_KEYS = frozenset(
    {
        "rules",
        "allowed_policies",
        "auto_select_max",
        "expected_sha256",
        "other_group_type",
        "drop_proxy_types",
        "drop_name_tokens",
        "manual_regions",
    }
)
OTHER_GROUP_OLD = "      type: 'select',\n      proxies: otherProxies,"
OTHER_GROUP_URL_TEST_NEW = (
    "      type: 'url-test',\n      tolerance: 50,\n      proxies: otherNodeNames,\n"
    "      ...(useAllProviders ? { use: providerNames } : {}),"
)
OTHER_GROUP_SELECT_NEW = (
    "      type: 'select',\n      proxies: otherNodeNames,\n"
    "      ...(useAllProviders ? { use: providerNames } : {}),"
)
OTHER_PROXIES_GUARD_OLD = 'otherProxies.length > 0'
OTHER_PROXIES_GUARD_NEW = '(otherNodeNames.length > 0 || useAllProviders)'
OTHER_PROXIES_GUARD_COUNT = 2

SECURITY_BASE_OLD = """  config['allow-lan'] = true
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
  config['tproxy-port'] = 7894"""
SECURITY_BASE_NEW = """  config['allow-lan'] = config['allow-lan'] ?? false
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
  config['tproxy-port'] = config['tproxy-port'] ?? 7894"""
SECURITY_TUN_OLD = """  config['tun'] = {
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
  }"""
SECURITY_TUN_NEW = """  config['tun'] = {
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
  }"""
SECURITY_DNS_LISTEN_OLD = "  listen: '0.0.0.0:1053',"
SECURITY_DNS_LISTEN_NEW = "  listen: '127.0.0.1:1053',"

RUNTIME_DEFAULT_REPLACEMENTS = (
    ("enable = args.enable || true", "enable = args.enable ?? true", "enable 默认值"),
    ("ruleSet = args.ruleSet || 'all'", "ruleSet = args.ruleSet ?? 'all'", "ruleSet 默认值"),
    ("regionSet = args.regionSet || 'all'", "regionSet = args.regionSet ?? 'all'", "regionSet 默认值"),
    ("interfaceName = args.interfaceName || ''", "interfaceName = args.interfaceName ?? ''", "interfaceName 默认值"),
    (
        "excludeHighPercentage = !!args.excludeHighPercentage || false",
        "excludeHighPercentage = args.excludeHighPercentage ?? false",
        "excludeHighPercentage 默认值",
    ),
    ("globalRatioLimit = args.globalRatioLimit || 2", "globalRatioLimit = args.globalRatioLimit ?? 2", "globalRatioLimit 默认值"),
    ("skipIps = args.skipIps || _skipIps", "skipIps = args.skipIps ?? _skipIps", "skipIps 默认值"),
    ("defaultDNS = args.defaultDNS || _chinaIpDns", "defaultDNS = args.defaultDNS ?? _chinaIpDns", "defaultDNS 默认值"),
    ("directDNS = args.directDNS || _chinaIpDns", "directDNS = args.directDNS ?? _chinaIpDns", "directDNS 默认值"),
    ("chinaDNS = args.chinaDNS || _chinaDohDns", "chinaDNS = args.chinaDNS ?? _chinaDohDns", "chinaDNS 默认值"),
    ("foreignDNS = args.foreignDNS || _foreignDohDns", "foreignDNS = args.foreignDNS ?? _foreignDohDns", "foreignDNS 默认值"),
    ("dns = args.dns || false", "dns = args.dns ?? false", "dns 默认值"),
    ("sniffer = args.sniffer || false", "sniffer = args.sniffer ?? false", "sniffer 默认值"),
    ("mode = args.mode || ''", "mode = args.mode ?? ''", "mode 默认值"),
    ("ipv6 = args.ipv6 || false", "ipv6 = args.ipv6 ?? false", "ipv6 默认值"),
    ("logLevel = args.logLevel || 'error'", "logLevel = args.logLevel ?? 'error'", "logLevel 默认值"),
    ("githubProxy = args.githubProxy || ''", "githubProxy = args.githubProxy ?? ''", "githubProxy 默认值"),
)
RUNTIME_STATE_OLD = "function main(config) {"
RUNTIME_STATE_NEW = """const runtimeState = {
  rules: rules.slice(),
  ruleProviders: JSON.parse(JSON.stringify(ruleProviders)),
}

function main(config) {"""
RUNTIME_RESET_JS = """  rules.splice(0, rules.length, ...runtimeState.rules)
  Object.keys(ruleProviders).forEach((key) => delete ruleProviders[key])
  Object.assign(ruleProviders, JSON.parse(JSON.stringify(runtimeState.ruleProviders)))
"""
PROXY_NORMALIZE_OLD = "  const proxies = config?.proxies || []"
PROXY_NORMALIZE_NEW = """  if (!Array.isArray(config.proxies)) {
    config.proxies = []
  }
  const proxies = config.proxies"""
PROVIDER_STATE_OLD = """  const proxyCount = proxies.length
  const proxyProviderCount =
    typeof config?.['proxy-providers'] === 'object' ? Object.keys(config['proxy-providers']).length : 0"""
PROVIDER_STATE_NEW = """  const proxyCount = proxies.length
  const providerNames =
    typeof config?.['proxy-providers'] === 'object' ? Object.keys(config['proxy-providers']) : []
  const proxyProviderCount = providerNames.length
  const useAllProviders = proxyCount === 0 && proxyProviderCount > 0"""
PROXY_UPSERT_OLD = """  config.proxies.push({
    name: '直连',
    type: 'direct',
    udp: true,
    'routing-mark': 5555,
  })

  config.proxies.push({
    name: '拒绝',
    type: 'reject',
    udp: false,
  })"""
PROXY_UPSERT_NEW = """  const upsertProxy = (proxy) => {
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
  })"""
RUNTIME_VALIDATION_OLD = """  config['rule-providers'] = ruleProviders

  return config"""
RUNTIME_VALIDATION_NEW = """  config['rule-providers'] = ruleProviders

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

  return config"""

PIN_REFRESH_HINT = (
    '上游可能已更新。确认可信后运行 python merge_override.py --print-hash，'
    "把打印出的 sha256 换进 custom_rules.yaml 的 expected_sha256"
)

POLICY_NAME_PATTERN = re.compile(r"""name:\s*'([^']+)'|name:\s*"([^"]+)\"""")


FAILOVER_GUARD = "...(fallbackGroupNames.length > 0 ? ['故障转移'] : [])"


def _with_guard(prefix: str, suffix: str) -> str:
    """把「故障转移组存在时才挂上」的守卫插进策略列表，避免四处各写一遍。"""
    return f"{prefix}{FAILOVER_GUARD}, {suffix}"

ALL_PROXY_NAMES_OLD = "  const generatedRegionGroups = []"
ALL_PROXY_NAMES_NEW = r"""  const allProxyNames = []
  Object.keys(regionGroups).forEach((key) => {
    const list = regionGroups[key].proxies
    for (let i = 0; i < list.length; i++) {
      allProxyNames.push(list[i])
    }
  })
  for (let i = 0; i < otherProxies.length; i++) {
    allProxyNames.push(otherProxies[i])
  }

  const dropProxyTypes = @@DROP_TYPES@@
  const dropNameTokens = @@DROP_TOKENS@@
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

  const generatedRegionGroups = []"""

REGION_GROUP_OLD = """  regionDefinitions.forEach((r) => {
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
  })"""
REGION_GROUP_NEW = """  regionDefinitions.forEach((r) => {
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
  })"""

REGION_REGEX_REPLACEMENTS = (
    (r"/港|🇭🇰|hk|hongkong|hong kong/i", r"/(?:^|[^a-z0-9])(?:hk|hongkong|hong kong)(?:[^a-z0-9]|$)|港|🇭🇰/i"),
    (r"/(?!.*aus)(?=.*(美|🇺🇸|us(?!t)|usa|american|united states)).*/i", r"/(?:^|[^a-z0-9])(?:us|usa|american|united states)(?:[^a-z0-9]|$)|美|🇺🇸/i"),
    (r"/日本|🇯🇵|jp|japan/i", r"/(?:^|[^a-z0-9])(?:jp|japan)(?:[^a-z0-9]|$)|日本|🇯🇵/i"),
    (r"/韩|🇰🇷|kr|korea/i", r"/(?:^|[^a-z0-9])(?:kr|korea)(?:[^a-z0-9]|$)|韩|🇰🇷/i"),
    (r"/新加坡|🇸🇬|sg|singapore/i", r"/(?:^|[^a-z0-9])(?:sg|singapore)(?:[^a-z0-9]|$)|新加坡|🇸🇬/i"),
    (r"/中国|🇨🇳|cn|china/i", r"/(?:^|[^a-z0-9])(?:cn|china)(?:[^a-z0-9]|$)|中国|🇨🇳/i"),
    (r"/台湾|台灣|🇹🇼|tw|taiwan|tai wan/i", r"/(?:^|[^a-z0-9])(?:tw|taiwan|tai wan)(?:[^a-z0-9]|$)|台湾|台灣|🇹🇼/i"),
    (r"/英|🇬🇧|uk|united kingdom|great britain/i", r"/(?:^|[^a-z0-9])(?:uk|united kingdom|great britain)(?:[^a-z0-9]|$)|英|🇬🇧/i"),
    (r"/德国|🇩🇪|de|germany/i", r"/(?:^|[^a-z0-9])(?:de|germany)(?:[^a-z0-9]|$)|德国|🇩🇪/i"),
    (r"/马来|🇲🇾|my|malaysia/i", r"/(?:^|[^a-z0-9])(?:my|malaysia)(?:[^a-z0-9]|$)|马来|🇲🇾/i"),
    (r"/土耳其|🇹🇷|tk|turkey/i", r"/(?:^|[^a-z0-9])(?:tk|turkey)(?:[^a-z0-9]|$)|土耳其|🇹🇷/i"),
    (r"/加拿大|🇨🇦|ca|canada/i", r"/(?:^|[^a-z0-9])(?:ca|canada)(?:[^a-z0-9]|$)|加拿大|🇨🇦/i"),
    (r"/澳大利亚|🇦🇺|au|australia|sydney/i", r"/(?:^|[^a-z0-9])(?:au|australia|sydney)(?:[^a-z0-9]|$)|澳大利亚|🇦🇺/i"),
)

FUNCTIONAL_GROUPS_OLD = "  const functionalGroups = []"
FUNCTIONAL_GROUPS_NEW = """  const functionalGroups = []

  functionalGroups.push({
    ...groupBaseOption,
    name: '自动选择',
    type: 'url-test',
    tolerance: 50,
    proxies: autoSelectProxies.length > 0 ? autoSelectProxies : ['直连'],
    ...(useAllProviders ? { use: providerNames } : {}),
    icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Available.png',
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
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Global.png',
    })
  }

@@MANUAL_REGION_GROUPS@@
"""

AUTO_SELECT_LIMIT_JS = """  const autoSelectMax = @@AUTO_MAX@@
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
"""


def render_all_proxy_names_js(options: MergeOptions) -> str:
    """把要剔除的代理类型与名称前缀渲染进排除表构造逻辑。"""
    return (
        ALL_PROXY_NAMES_NEW.replace("@@DROP_TYPES@@", json.dumps(list(options.drop_proxy_types)))
        .replace("@@DROP_TOKENS@@", json.dumps(list(options.drop_name_tokens), ensure_ascii=False))
    )


def render_manual_region_groups_js(options: MergeOptions) -> str:
    groups = [
        {"source": source, "name": name}
        for source, name in options.manual_regions
    ]
    serialized = json.dumps(groups, ensure_ascii=False, indent=2)
    return (
        "  const manualRegionGroupNames = []\n"
        "  const manualRegionGroups = "
        + serialized
        + "\n"
        + "  manualRegionGroups.forEach((item) => {\n"
        "    const sourceGroup = generatedRegionGroups.find((g) => g.name === item.source)\n"
        "    if (sourceGroup && Array.isArray(sourceGroup.proxies) && sourceGroup.proxies.length > 0) {\n"
        "      manualRegionGroupNames.push(item.name)\n"
        "      functionalGroups.push({\n"
        "        ...groupBaseOption,\n"
        "        name: item.name,\n"
        "        type: 'select',\n"
        "        proxies: sourceGroup.proxies.slice(),\n"
        "        icon: sourceGroup.icon,\n"
        "      })\n"
        "    }\n"
        "  })\n"
    )


def render_functional_groups_js(options: MergeOptions) -> str:
    """把节点数上限渲染进「自动选择」组的取样逻辑，0 表示不设上限。"""
    head, _, tail = FUNCTIONAL_GROUPS_NEW.partition("\n")
    limited = AUTO_SELECT_LIMIT_JS.replace("@@AUTO_MAX@@", str(options.auto_select_max))
    rendered = head + "\n" + limited + "\n" + tail
    return rendered.replace("@@MANUAL_REGION_GROUPS@@", render_manual_region_groups_js(options))


DEFAULT_AUTO_SELECT_MAX = 80

DEFAULT_NODE_OLD = "proxies: [...regionGroupNames, '其他节点', '直连']"
DEFAULT_NODE_NEW = _with_guard("proxies: ['自动选择', ", "...manualRegionGroupNames, ...regionGroupNames, '其他节点', '直连']")

GROUP_PROXIES_DEFAULT_OLD = "groupProxies = ['默认节点', ...regionGroupNames, '直连']"
GROUP_PROXIES_DEFAULT_NEW = _with_guard("groupProxies = ['自动选择', ", "'默认节点', ...regionGroupNames, '直连']")

GROUP_PROXIES_MEDIA_OLD = "groupProxies = ['默认节点', '直连', ...regionGroupNames]"
GROUP_PROXIES_MEDIA_NEW = _with_guard("groupProxies = ['自动选择', ", "'默认节点', '直连', ...regionGroupNames]")

OTHER_NET_OLD = "proxies: ['默认节点', '国内网站', ...regionGroupNames]"
OTHER_NET_NEW = _with_guard("proxies: ['自动选择', ", "'默认节点', '国内网站', ...regionGroupNames]")


class MergeError(RuntimeError):
    pass


class RuleConfig(NamedTuple):
    rules: list[str]
    allowed_policies: frozenset[str]
    auto_select_max: int | None
    expected_sha256: frozenset[str]
    other_group_type: str | None
    drop_proxy_types: tuple[str, ...] | None
    drop_name_tokens: tuple[str, ...] | None
    manual_regions: tuple[tuple[str, str], ...] | None


class MergeOptions(NamedTuple):
    auto_select_max: int = DEFAULT_AUTO_SELECT_MAX
    other_group_type: str = "url-test"
    drop_proxy_types: tuple[str, ...] = DEFAULT_DROP_PROXY_TYPES
    drop_name_tokens: tuple[str, ...] = DEFAULT_DROP_NAME_TOKENS
    manual_regions: tuple[tuple[str, str], ...] = DEFAULT_MANUAL_REGIONS


def read_rules_yaml(path: Path) -> dict:
    if not path.exists():
        raise MergeError(f"找不到规则文件: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MergeError(f"规则文件读取失败: {path}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise MergeError(f"{path} 不是合法 YAML: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise MergeError(f"{path} 顶层必须是键值映射（含 rules 列表）")
    return data


def parse_rules(raw_rules: object, path: Path) -> list[str]:
    if not isinstance(raw_rules, list):
        raise MergeError(f"{path} 缺少 rules 列表")
    cleaned: list[str] = []
    for index, item in enumerate(raw_rules, start=1):
        if not isinstance(item, str) or not item.strip():
            raise MergeError(f"{path} 第 {index} 条规则必须是非空字符串")
        rule = item.strip()
        if "," not in rule:
            raise MergeError(f"{path} 第 {index} 条规则格式无效: {rule}")
        parts = [part.strip() for part in rule.split(",")]
        rule_type = parts[0].upper()
        if rule_type not in RULE_TYPES:
            raise MergeError(
                f"{path} 第 {index} 条规则类型无效: {parts[0]}（常用类型: {TYPE_HINTS}）"
            )
        is_terminator = rule_type in MATCH_TYPES
        fields = 2 if is_terminator else 3
        if len(parts) < fields:
            expected = "类型,策略" if is_terminator else "类型,匹配内容,策略"
            raise MergeError(f"{path} 第 {index} 条规则格式无效，应为 {expected}: {rule}")
        if is_terminator and len(parts) != 2:
            raise MergeError(f"{path} 第 {index} 条 MATCH/FINAL 规则只能包含类型和策略: {rule}")
        if not is_terminator:
            if len(parts) > 4:
                raise MergeError(f"{path} 第 {index} 条规则字段过多: {rule}")
            if len(parts) == 4 and (
                rule_type not in NO_RESOLVE_TYPES or parts[3].lower() != "no-resolve"
            ):
                raise MergeError(
                    f"{path} 第 {index} 条规则仅 IP/GEOIP 类型可使用 no-resolve: {rule}"
                )
        required = ((1, "策略"),) if is_terminator else ((1, "匹配内容"), (2, "策略"))
        for position, label in required:
            if not parts[position]:
                raise MergeError(f"{path} 第 {index} 条规则的{label}为空: {rule}")
        if any(not part for part in parts[3:]):
            raise MergeError(f"{path} 第 {index} 条规则存在空字段: {rule}")
        cleaned.append(rule)
    return cleaned


def parse_allowed_policies(data: dict, path: Path) -> frozenset[str]:
    raw = data.get("allowed_policies")
    if raw is None:
        return frozenset()
    if not isinstance(raw, list):
        raise MergeError(f"{path} 的 allowed_policies 必须是字符串列表")
    allowed: set[str] = set()
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, str) or not item.strip():
            raise MergeError(f"{path} 的 allowed_policies 第 {index} 项必须是非空字符串")
        allowed.add(item.strip())
    return frozenset(allowed)


def normalize_sha256(values: list[str], origin: str) -> set[str]:
    result: set[str] = set()
    for index, item in enumerate(values, start=1):
        value = item.strip() if isinstance(item, str) else ""
        if not SHA256_PATTERN.fullmatch(value):
            raise MergeError(f"{origin} 第 {index} 项不是合法的 sha256（64 位十六进制）: {item}")
        result.add(value.lower())
    return result


def parse_auto_select_max(data: dict, path: Path) -> int | None:
    raw = data.get("auto_select_max")
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise MergeError(f"{path} 的 auto_select_max 必须是不小于 0 的整数（0 表示不限）")
    return raw


def parse_expected_sha256(data: dict, path: Path) -> frozenset[str]:
    raw = data.get("expected_sha256")
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raise MergeError(f"{path} 的 expected_sha256 必须是 sha256 字符串或字符串列表")
    return frozenset(normalize_sha256(raw, f"{path} 的 expected_sha256"))


def parse_drop_list(data: dict, field: str, path: Path) -> tuple[str, ...] | None:
    raw = data.get(field)
    if raw is None:
        return None
    if not isinstance(raw, list) or not raw:
        raise MergeError(f"{path} 的 {field} 必须是非空字符串列表")
    cleaned: list[str] = []
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, str) or not item.strip():
            raise MergeError(f"{path} 的 {field} 第 {index} 项必须是非空字符串")
        cleaned.append(item.strip().lower())
    return tuple(dict.fromkeys(cleaned))


def parse_manual_regions(data: dict, path: Path) -> tuple[tuple[str, str], ...] | None:
    raw = data.get("manual_regions")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise MergeError(f"{path} 的 manual_regions 必须是键值映射")
    result: list[tuple[str, str]] = []
    names: set[str] = set()
    for key, value in raw.items():
        if not isinstance(key, str) or not key.strip():
            raise MergeError(f"{path} 的 manual_regions 键必须是非空字符串")
        if not isinstance(value, dict):
            raise MergeError(f"{path} 的 manual_regions.{key} 必须是键值映射")
        unknown = set(value) - {"source", "name"}
        if unknown:
            raise MergeError(
                f"{path} 的 manual_regions.{key} 包含未知字段: {', '.join(sorted(unknown))}"
            )
        source = value.get("source")
        name = value.get("name", f"{key.strip()}手动")
        if not isinstance(source, str) or not source.strip():
            raise MergeError(f"{path} 的 manual_regions.{key}.source 必须是非空字符串")
        if not isinstance(name, str) or not name.strip():
            raise MergeError(f"{path} 的 manual_regions.{key}.name 必须是非空字符串")
        source = source.strip()
        name = name.strip()
        if name in names:
            raise MergeError(f"{path} 的 manual_regions 存在重名: {name}")
        names.add(name)
        result.append((source, name))
    return tuple(result)


def parse_other_group_type(data: dict, path: Path) -> str | None:
    raw = data.get("other_group_type")
    if raw is None:
        return None
    if not isinstance(raw, str) or raw.strip() not in OTHER_GROUP_TYPES:
        choices = " / ".join(OTHER_GROUP_TYPES)
        raise MergeError(f"{path} 的 other_group_type 只能是 {choices}: {raw}")
    return raw.strip()


def load_rule_config(path: Path) -> RuleConfig:
    data = read_rules_yaml(path)
    unknown = set(data) - KNOWN_CONFIG_KEYS
    if unknown:
        raise MergeError(f"{path} 包含未知配置字段: {', '.join(sorted(unknown))}")
    return RuleConfig(
        parse_rules(data.get("rules"), path),
        parse_allowed_policies(data, path),
        parse_auto_select_max(data, path),
        parse_expected_sha256(data, path),
        parse_other_group_type(data, path),
        parse_drop_list(data, "drop_proxy_types", path),
        parse_drop_list(data, "drop_name_tokens", path),
        parse_manual_regions(data, path),
    )


def build_merge_options(args: argparse.Namespace, config: RuleConfig) -> MergeOptions:
    auto_select_max = (
        args.auto_select_max
        if args.auto_select_max is not None
        else (config.auto_select_max if config.auto_select_max is not None else DEFAULT_AUTO_SELECT_MAX)
    )
    if auto_select_max < 0:
        raise MergeError("自动选择组节点上限不能是负数")
    other_group_type = args.other_group_type or config.other_group_type or "url-test"
    if other_group_type not in OTHER_GROUP_TYPES:
        raise MergeError(f"--other-group-type 只能是 {' / '.join(OTHER_GROUP_TYPES)}")
    return MergeOptions(
        auto_select_max=auto_select_max,
        other_group_type=other_group_type,
        drop_proxy_types=config.drop_proxy_types or DEFAULT_DROP_PROXY_TYPES,
        drop_name_tokens=config.drop_name_tokens or DEFAULT_DROP_NAME_TOKENS,
        manual_regions=(
            config.manual_regions
            if config.manual_regions is not None
            else DEFAULT_MANUAL_REGIONS
        ),
    )


def load_rules(path: Path) -> list[str]:
    return load_rule_config(path).rules


def rule_target(rule: str) -> str:
    """取出规则的目标策略：MATCH/FINAL 在第 2 段，其余类型在第 3 段。"""
    parts = [part.strip() for part in rule.split(",")]
    index = 1 if parts[0].upper() in MATCH_TYPES else 2
    return parts[index]


def collect_defined_policies(script: str) -> set[str]:
    """从产物里静态提取可被规则引用的策略名（策略组 + 内建 reject/direct 节点）。"""
    names = {
        match.group(1) or match.group(2)
        for match in POLICY_NAME_PATTERN.finditer(script)
        if (match.group(1) or match.group(2))
    }
    names |= {f"{FAILOVER_PREFIX}{name}" for name in list(names)}
    names |= set(BUILTIN_POLICIES)
    return names


def validate_rule_targets(script: str, rules: list[str], extra_allowed: set[str]) -> None:
    defined = collect_defined_policies(script) | extra_allowed
    missing: list[str] = []
    seen: set[str] = set()
    for index, rule in enumerate(rules, start=1):
        target = rule_target(rule)
        if target in defined:
            continue
        if target not in seen:
            seen.add(target)
            missing.append(f"  第 {index} 条规则 {rule} 引用了未知策略: {target}")
    if missing:
        sample = ", ".join(sorted(defined, key=lambda n: (len(n), n))[:10])
        raise MergeError(
            "规则目标校验失败（策略在生成的脚本里不存在，Clash 会整体加载失败）:\n"
            + "\n".join(missing)
            + f"\n脚本内可用策略示例: {sample}"
            + "\n若目标来自订阅节点名，请用 allowed_policies 或 --allow-policy 放行；"
            "确认无误可用 --skip-policy-check 跳过校验"
        )


def assert_unique_policy_names(script: str) -> None:
    counter = Counter(
        match.group(1) or match.group(2) for match in POLICY_NAME_PATTERN.finditer(script)
    )
    dups = {name: count for name, count in counter.items() if count > 1}
    if dups:
        detail = "、".join(f"{name} x{count}" for name, count in sorted(dups.items()))
        raise MergeError(
            f"产物中存在重复的策略名，Clash 会拒绝加载: {detail}"
            "（上游脚本可能新增了同名策略组，确认无误可用 --skip-policy-check 跳过）"
        )


def build_custom_rules_js(rules: list[str]) -> str:
    reset = "\n" + RUNTIME_RESET_JS
    if not rules:
        return reset + "  // === 用户自定义优先规则：无 ===\n"
    items = ",\n".join(f"    {json.dumps(rule, ensure_ascii=False)}" for rule in rules)
    return (
        reset
        + "  // === 以下为用户自定义优先规则 ===\n"
        f"  const customRules = [\n{items}\n  ]\n"
        "  for (let i = customRules.length - 1; i >= 0; i--) {\n"
        "    rules.unshift(customRules[i])\n"
        "  }\n"
        "  // === 自定义规则结束 ===\n"
    )


def replace_once(haystack: str, old: str, new: str, label: str) -> str:
    count = haystack.count(old)
    if count != 1:
        raise MergeError(f"替换失败 [{label}]: 期望出现 1 次，实际 {count} 次。远程脚本格式可能已变")
    return haystack.replace(old, new, 1)


def replace_required(haystack: str, old: str, new: str, label: str) -> str:
    if old not in haystack:
        raise MergeError(f"替换失败 [{label}]: 未找到预期内容。远程脚本格式可能已变")
    return haystack.replace(old, new)


def replace_exact(
    haystack: str, old: str, new: str, expected: int, label: str
) -> str:
    count = haystack.count(old)
    if count != expected:
        raise MergeError(
            f"替换失败 [{label}]: 期望出现 {expected} 次，实际 {count} 次。远程脚本格式可能已变"
        )
    return haystack.replace(old, new)


def harden_security_config(script: str) -> str:
    script = replace_once(script, SECURITY_BASE_OLD, SECURITY_BASE_NEW, "安全基础配置")
    script = replace_once(script, SECURITY_TUN_OLD, SECURITY_TUN_NEW, "TUN 默认配置")
    return replace_once(
        script,
        SECURITY_DNS_LISTEN_OLD,
        SECURITY_DNS_LISTEN_NEW,
        "DNS 监听地址",
    )


def fix_runtime_defaults(script: str) -> str:
    for old, new, label in RUNTIME_DEFAULT_REPLACEMENTS:
        script = replace_once(script, old, new, label)
    return script


def fix_region_regexes(script: str) -> str:
    for old, new in REGION_REGEX_REPLACEMENTS:
        script = replace_once(script, old, new, "地区正则")
    return script


def load_resource_url_replacements(path: Path = RESOURCE_PINS_PATH) -> tuple[tuple[str, str], ...]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise MergeError(f"资源锁定文件读取失败: {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise MergeError(f"资源锁定文件不是合法 JSON: {path}: {exc}") from exc
    resources = data.get("resources") if isinstance(data, dict) else None
    if not isinstance(resources, dict) or not resources:
        raise MergeError(f"资源锁定文件缺少 resources 映射: {path}")
    replacements: list[tuple[str, str]] = []
    for name, item in resources.items():
        if not isinstance(item, dict):
            raise MergeError(f"资源锁定项 {name} 必须是键值映射")
        source = item.get("source")
        target = item.get("target")
        value = item.get("value")
        if not all(isinstance(part, str) and part for part in (source, target, value)):
            raise MergeError(f"资源锁定项 {name} 必须包含 source、target、value")
        try:
            rendered = target.format(value=value)
        except (KeyError, ValueError) as exc:
            raise MergeError(f"资源锁定项 {name} 的 target 格式无效: {exc}") from exc
        replacements.append((source, rendered))
    return tuple(replacements)


RESOURCE_URL_REPLACEMENTS = load_resource_url_replacements()


def pin_resource_urls(script: str) -> str:
    for old, new in RESOURCE_URL_REPLACEMENTS:
        script = replace_required(script, old, new, "辅助资源版本锁定")
    return script


def make_runtime_idempotent(script: str) -> str:
    script = replace_once(script, RUNTIME_STATE_OLD, RUNTIME_STATE_NEW, "运行时状态快照")
    script = replace_once(script, PROXY_NORMALIZE_OLD, PROXY_NORMALIZE_NEW, "代理列表规范化")
    script = replace_once(script, PROVIDER_STATE_OLD, PROVIDER_STATE_NEW, "Provider 状态")
    script = replace_once(script, PROXY_UPSERT_OLD, PROXY_UPSERT_NEW, "内置代理幂等写入")
    return replace_once(
        script,
        RUNTIME_VALIDATION_OLD,
        RUNTIME_VALIDATION_NEW,
        "运行时策略校验",
    )


class RemoteScript(NamedTuple):
    text: str
    sha256: str
    source: str
    from_cache: bool


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def cache_age_days(path: Path) -> float:
    return max(0.0, (time.time() - path.stat().st_mtime) / 86400.0)


def load_cached_script(cache_path: Path, expected: set[str]) -> RemoteScript:
    text = read_script(cache_path, "缓存文件")
    if SCRIPT_MARKER not in text:
        raise MergeError(f"缓存文件缺少 '{SCRIPT_MARKER}'，已损坏或版本不符: {cache_path}")
    digest = sha256_of(text)
    if expected and digest not in expected:
        raise MergeError(
            f"缓存脚本 sha256 {digest} 与期望值不符: "
            f"{' '.join(sorted(expected))}"
            + "\n" + PIN_REFRESH_HINT
        )
    age = cache_age_days(cache_path)
    if age > CACHE_WARN_DAYS:
        print(f"警告: 缓存已 {age:.0f} 天未更新，上游脚本可能已变化: {cache_path}")
    else:
        print(f"使用本地缓存（{age:.0f} 天前）: {cache_path}")
    return RemoteScript(text, digest, str(cache_path), True)


def download_remote(
    urls: list[str],
    cache_path: Path,
    timeout: int = REQUEST_TIMEOUT,
    expected_sha256: set[str] | None = None,
    write_cache: bool = True,
    require_sha256: bool = False,
) -> RemoteScript:
    pinned = {value.strip().lower() for value in expected_sha256 or set() if value.strip()}
    if require_sha256 and not pinned:
        raise MergeError("--require-sha256 需要至少配置一个 expected_sha256")
    net_errors: list[str] = []
    invalid: list[str] = []
    sha_mismatch = False
    for url in urls:
        print(f"正在下载远程脚本: {url}")
        current_url = url
        try:
            for redirect_count in range(MAX_REDIRECTS + 1):
                resp = requests.get(
                    current_url,
                    timeout=timeout,
                    headers=REQUEST_HEADERS,
                    allow_redirects=False,
                )
                if resp.status_code in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("Location")
                    if not location:
                        raise ValueError("重定向缺少 Location")
                    current_url = urljoin(current_url, location)
                    if urlparse(current_url).scheme != "https":
                        raise ValueError("重定向地址必须使用 HTTPS")
                    if redirect_count == MAX_REDIRECTS:
                        raise ValueError("重定向次数超过限制")
                    continue
                resp.raise_for_status()
                break
        except Exception as exc:
            net_errors.append(f"{url}: {exc}")
            print(f"网络失败，尝试下一个源: {exc}")
            continue
        content = resp.content
        if len(content) > MAX_SCRIPT_BYTES:
            invalid.append(f"{url}: 内容超过 {MAX_SCRIPT_BYTES} 字节限制")
            print("远程内容过大，尝试下一个源")
            continue
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            invalid.append(f"{url}: 内容不是合法 UTF-8: {exc}")
            print("远程内容编码无效，尝试下一个源")
            continue
        digest = sha256_bytes(content)
        if SCRIPT_MARKER not in text:
            invalid.append(f"{url}: 内容缺少 '{SCRIPT_MARKER}'，sha256 {digest[:12]}")
            print("内容不像 YaNet 覆盖脚本，尝试下一个源")
            continue
        if pinned and digest not in pinned:
            sha_mismatch = True
            invalid.append(f"{url}: sha256 {digest} 与期望值不符")
            print("sha256 校验不通过，尝试下一个源")
            continue
        if write_cache:
            try:
                atomic_write_text(cache_path, text)
            except OSError as exc:
                print(f"缓存写入失败（不影响本次合并）: {exc}")
        print(f"下载成功，脚本长度: {len(content)}，sha256: {digest}")
        return RemoteScript(text, digest, url, False)
    if cache_path.exists():
        print("所有远程源失败，回退本地缓存")
        return load_cached_script(cache_path, pinned)
    detail: list[str] = []
    if net_errors:
        detail.append("网络失败:\n  " + "\n".join(net_errors))
    if invalid:
        detail.append("内容校验失败:\n  " + "\n".join(invalid))
    if not detail:
        detail.append("未配置任何下载源")
    message = "下载远程脚本失败:\n" + "\n".join(detail)
    if sha_mismatch:
        message += "\n" + PIN_REFRESH_HINT
    raise MergeError(message)


def merge_script(
    remote_code: str,
    rules: list[str],
    options: MergeOptions | None = None,
) -> str:
    opts = options or MergeOptions()
    match = ENABLE_PATTERN.search(remote_code)
    if not match:
        raise MergeError("未找到 'if (!enable) return config' 语句，脚本格式可能已变")

    combined = remote_code[: match.end()] + build_custom_rules_js(rules) + remote_code[match.end() :]
    combined = fix_runtime_defaults(combined)
    combined = replace_once(
        combined, ALL_PROXY_NAMES_OLD, render_all_proxy_names_js(opts), "allProxyNames"
    )
    combined = fix_region_regexes(combined)
    combined = replace_once(combined, REGION_GROUP_OLD, REGION_GROUP_NEW, "地区组过滤")
    combined = replace_once(
        combined,
        FUNCTIONAL_GROUPS_OLD,
        render_functional_groups_js(opts),
        "functionalGroups",
    )
    combined = replace_once(combined, DEFAULT_NODE_OLD, DEFAULT_NODE_NEW, "默认节点 proxies")
    combined = replace_once(combined, GROUP_PROXIES_DEFAULT_OLD, GROUP_PROXIES_DEFAULT_NEW, "服务组 proxies")
    combined = replace_once(combined, GROUP_PROXIES_MEDIA_OLD, GROUP_PROXIES_MEDIA_NEW, "港澳台媒体 proxies")
    combined = replace_once(combined, OTHER_NET_OLD, OTHER_NET_NEW, "其他外网 proxies")
    other_group_new = (
        OTHER_GROUP_URL_TEST_NEW
        if opts.other_group_type == "url-test"
        else OTHER_GROUP_SELECT_NEW
    )
    combined = replace_once(combined, OTHER_GROUP_OLD, other_group_new, "其他节点 group")
    combined = replace_exact(
        combined,
        OTHER_PROXIES_GUARD_OLD,
        OTHER_PROXIES_GUARD_NEW,
        OTHER_PROXIES_GUARD_COUNT,
        "其他节点 判空守卫",
    )
    combined = harden_security_config(combined)
    combined = make_runtime_idempotent(combined)
    return pin_resource_urls(combined)


def path_arg(raw: str) -> Path:
    return Path(raw).expanduser()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="拉取 YaNet 脚本并注入自定义分流规则")
    parser.add_argument(
        "--rules",
        type=path_arg,
        default=DEFAULT_RULES,
        help="自定义规则 YAML 路径（默认值锚定脚本目录，传入相对路径按当前目录解析）",
    )
    parser.add_argument("--output", type=path_arg, default=DEFAULT_OUTPUT, help="输出 JS 路径")
    parser.add_argument("--cache", type=path_arg, default=CACHE_PATH, help="远程脚本缓存路径")
    parser.add_argument("--offline", action="store_true", help="只使用本地缓存，不访问网络")
    parser.add_argument(
        "--print-hash",
        action="store_true",
        help="只取上游脚本并打印 sha256，不合并、不写任何文件，用于更新 expected_sha256",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="只比较生成结果与 --output，不写文件；产物过期时返回退出码 1",
    )
    parser.add_argument(
        "--allow-policy",
        action="append",
        default=[],
        metavar="NAME",
        help="额外放行的目标策略名（订阅里的节点名等），可重复使用",
    )
    parser.add_argument(
        "--skip-policy-check",
        action="store_true",
        help="跳过规则目标策略组与产物策略名校验",
    )
    parser.add_argument(
        "--auto-select-max",
        type=int,
        default=None,
        metavar="N",
        help=f"自动选择组的节点数上限，0 表示不限，默认 {DEFAULT_AUTO_SELECT_MAX}",
    )
    parser.add_argument(
        "--other-group-type",
        choices=OTHER_GROUP_TYPES,
        default=None,
        help="其他节点组类型，默认 url-test（自动测速），可设回 select 手动选",
    )
    parser.add_argument(
        "--expect-sha256",
        action="append",
        default=[],
        metavar="HEX",
        help="上游脚本 sha256 期望值，可重复使用；全部不匹配时报错",
    )
    parser.add_argument(
        "--require-sha256",
        action="store_true",
        help="要求必须配置至少一个上游 sha256，用于 CI 和发布构建",
    )
    return parser.parse_args(argv)


def read_script(path: Path, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MergeError(f"{label}读取失败: {path}: {exc}") from exc


def atomic_write_text(path: Path, content: str) -> None:
    temp_path: Path | None = None
    try:
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        temp_path = Path(temp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
    except OSError:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass
        raise


def write_output(path: Path, content: str) -> None:
    try:
        atomic_write_text(path, content)
    except OSError as exc:
        raise MergeError(f"输出文件写入失败: {path}（请确认父目录存在且可写）: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        output_path = args.output.resolve()
        cache_path = args.cache.resolve()
        rules_path = args.rules.resolve()
        if len({output_path, cache_path, rules_path}) != 3:
            raise MergeError("--rules、--cache、--output 必须指向不同的路径")
        if args.print_hash:
            if args.offline:
                if not args.cache.exists():
                    raise MergeError(f"--offline 需要缓存文件: {args.cache}")
                script = load_cached_script(args.cache, set())
            else:
                script = download_remote(
                    REMOTE_URLS,
                    args.cache,
                    write_cache=False,
                )
            print(f"上游脚本: {script.source}，sha256 {script.sha256}，长度 {len(script.text)}")
            origin = "本地缓存" if script.from_cache else script.source
            print(f"可用于锁定的 sha256: {script.sha256}（来源: {origin}）")
            print("这次没有生成也没有改动任何文件；把上面的值填进 expected_sha256 即可更新锁定")
            return 0
        config = load_rule_config(args.rules)
        rules = config.rules
        print(f"已加载 {len(rules)} 条自定义规则: {args.rules}")
        options = build_merge_options(args, config)
        cli_hashes = normalize_sha256(args.expect_sha256, "--expect-sha256")
        pinned = cli_hashes | set(config.expected_sha256)
        if args.require_sha256 and not pinned:
            raise MergeError("--require-sha256 需要至少配置一个 expected_sha256")
        if args.offline:
            if not args.cache.exists():
                raise MergeError(f"--offline 需要缓存文件: {args.cache}")
            script = load_cached_script(args.cache, pinned)
        else:
            script = download_remote(
                REMOTE_URLS,
                args.cache,
                expected_sha256=pinned,
                write_cache=False,
                require_sha256=args.require_sha256,
            )
        print(f"上游脚本: {script.source}，sha256 {script.sha256}，长度 {len(script.text)}")
        combined = merge_script(script.text, rules, options)
        if args.skip_policy_check:
            print("已跳过产物策略名校验")
        else:
            extra = {name.strip() for name in args.allow_policy if name.strip()}
            validate_rule_targets(combined, rules, extra | set(config.allowed_policies))
            assert_unique_policy_names(combined)
            print("规则目标与策略名唯一性校验通过")
        if args.check:
            if not args.output.exists():
                raise MergeError(f"找不到用于比较的产物文件: {args.output}")
            existing = read_script(args.output, "产物文件")
            if existing != combined:
                print(
                    f"产物已过期: {args.output}\n请运行 python merge_override.py 重新生成并提交",
                    file=sys.stderr,
                )
                return 1
            print(f"产物是最新: {args.output}，sha256 {sha256_of(combined)}")
            return 0
        write_output(args.output, combined)
        if not script.from_cache:
            try:
                atomic_write_text(args.cache, script.text)
            except OSError as exc:
                print(f"缓存写入失败（不影响本次合并）: {exc}")
        limit = f"{options.auto_select_max}" if options.auto_select_max > 0 else "不限"
        print(
            f"合并完成，已保存到: {args.output}，产物 sha256 {sha256_of(combined)}，"
            f"自动选择节点上限 {limit}，其他节点组类型 {options.other_group_type}"
        )
        return 0
    except MergeError as exc:
        print(f"合并出错: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"文件操作失败: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
