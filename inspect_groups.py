#!/usr/bin/env python3
"""体检脚本：只读检查生成的覆盖脚本，不写任何文件。

用法：
    python inspect_groups.py                      # 体检默认产物 my_merged_override.js
    python inspect_groups.py --artifact 某路径.js
    python inspect_groups.py --rules custom_rules.yaml
    python inspect_groups.py --nodes 60           # 每个地区造 60 个假节点再看
    python inspect_groups.py --json               # 输出机器可读的 JSON

原理：用假节点在 node 里真跑一遍脚本的 main()，把生成的策略组结构打印成表格，
顺便检查空组、重名、残留入口类条目和自动选择组超上限。
退出码 0 表示没问题，1 表示文件缺失或发现问题，2 表示 node 或脚本运行错误。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import merge_override as mo

ROOT = Path(__file__).resolve().parent
DEFAULT_ARTIFACT = ROOT / "my_merged_override.js"
DEFAULT_RULES = ROOT / "custom_rules.yaml"
AUTO_GROUP_NAME = "自动选择"
BUILTIN_ENTRY_NAMES = {
    "直连", "拒绝", "放行", "屏蔽", "拦截",
    "direct", "reject", "reject-drop", "pass", "compatible", "global",
}
TOKEN_SPLIT = re.compile(r"[|\s\-/_.:,]+")
AUTO_MAX_PATTERN = re.compile(r"const\s+autoSelectMax\s*=\s*(\d+)")
DROP_TOKENS_PATTERN = re.compile(r"const\s+dropNameTokens\s*=\s*(\[[^\]]*\])")
DROP_TYPES_PATTERN = re.compile(r"const\s+dropProxyTypes\s*=\s*(\[[^\]]*\])")

HARNESS = """
import { readFileSync } from 'fs'
const src = readFileSync(process.env.ARTIFACT_PATH, 'utf8')
const perRegion = Number(process.env.NODES_PER_REGION || '40')
const regions = [['HK node '], ['US node '], ['JP node ']]
const proxies = []
for (const [prefix] of regions) {
  for (let i = 1; i <= perRegion; i++) {
    proxies.push({ name: prefix + i + ' | x1.5', type: 'vless' })
  }
}
proxies.push({ name: 'Extra Latency 1', type: 'ss' })
proxies.push({ name: 'Extra Latency 2', type: 'ss' })
proxies.push({ name: 'DIRECT entrance', type: 'direct' })
const config = {
  proxies,
  rules: [],
  'proxy-groups': [],
  'proxy-providers': {},
}
const main = new Function('$arguments', 'return (function(){' + src + '\\nreturn main})()')({})
const out = main(config)
const groups = (out['proxy-groups'] || []).map((g) => ({
  name: g.name,
  type: g.type || '',
  proxies: Array.isArray(g.proxies) ? g.proxies : [],
  use: Array.isArray(g.use) ? g.use : [],
}))
console.log(JSON.stringify({ groups, rules: out.rules || [] }))
"""


def leading_token(name: str) -> str:
    parts = [part for part in TOKEN_SPLIT.split(name.strip().lower()) if part]
    return parts[0] if parts else ""


def group_member_count(group: dict) -> int:
    return len(group.get("proxies", [])) + len(group.get("use", []))


def display_width(text: str) -> int:
    return sum(2 if ord(ch) > 127 else 1 for ch in text)


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - display_width(text))


def load_options(rules_path: Path, auto_max: int | None, other_group_type: str | None) -> mo.MergeOptions:
    if not rules_path.exists():
        return mo.MergeOptions(
            auto_select_max=auto_max if auto_max is not None else mo.DEFAULT_AUTO_SELECT_MAX,
            other_group_type=other_group_type or "url-test",
        )
    config = mo.load_rule_config(rules_path)
    args = argparse.Namespace(auto_select_max=auto_max, other_group_type=other_group_type)
    return mo.build_merge_options(args, config)


def extract_artifact_settings(source: str, fallback: mo.MergeOptions) -> mo.MergeOptions:
    auto_match = AUTO_MAX_PATTERN.search(source)
    tokens_match = DROP_TOKENS_PATTERN.search(source)
    types_match = DROP_TYPES_PATTERN.search(source)
    auto_max = int(auto_match.group(1)) if auto_match else fallback.auto_select_max
    drop_name_tokens = fallback.drop_name_tokens
    drop_proxy_types = fallback.drop_proxy_types
    if tokens_match:
        drop_name_tokens = tuple(str(item).lower() for item in json.loads(tokens_match.group(1)))
    if types_match:
        drop_proxy_types = tuple(str(item).lower() for item in json.loads(types_match.group(1)))
    return mo.MergeOptions(
        auto_select_max=auto_max,
        other_group_type=fallback.other_group_type,
        drop_proxy_types=drop_proxy_types,
        drop_name_tokens=drop_name_tokens,
    )


def run_artifact(artifact: Path, nodes_per_region: int) -> dict:
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("找不到 node 命令，没法真跑脚本；装好 node 再体检")
    env = os.environ.copy()
    env.update(
        {
            "ARTIFACT_PATH": str(artifact),
            "NODES_PER_REGION": str(nodes_per_region),
            "PATH": str(Path(node).parent) + os.pathsep + env.get("PATH", ""),
        }
    )
    try:
        proc = subprocess.run(
            [node, "-e", HARNESS],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("用 node 跑脚本超时（30 秒）") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"用 node 跑脚本失败：\n{proc.stderr.strip()}")
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError("node 没有返回有效的 JSON 结果") from exc


def inspect(
    summary: dict,
    auto_max: int,
    drop_name_tokens: tuple[str, ...] = mo.DEFAULT_DROP_NAME_TOKENS,
) -> list[str]:
    problems: list[str] = []
    groups = summary.get("groups", [])
    names = [group["name"] for group in groups]
    judged_tokens = {token.lower() for token in drop_name_tokens}

    duplicated = sorted(name for name, count in Counter(names).items() if count > 1)
    if duplicated:
        problems.append("策略组重名，Clash 会整体拒载: " + "、".join(duplicated))

    for group in groups:
        if not group.get("proxies") and not group.get("use"):
            problems.append(f"策略组 {group['name']} 成员为空，Clash 会拒载")

    for group in groups:
        leftovers = [
            name
            for name in group.get("proxies", [])
            if name.strip().lower() not in BUILTIN_ENTRY_NAMES
            and leading_token(name) in judged_tokens
        ]
        if leftovers:
            problems.append(
                f"策略组 {group['name']} 仍混进入口类条目: " + "、".join(leftovers[:3])
            )

    if auto_max > 0:
        for group in groups:
            if group.get("name") == AUTO_GROUP_NAME and group.get("type") == "url-test":
                if len(group.get("proxies", [])) > auto_max:
                    problems.append(
                        f"测速组 {group['name']} 有 {len(group['proxies'])} 个成员，超过上限 {auto_max}"
                    )
    return problems


def print_table(summary: dict, auto_max: int) -> None:
    groups = summary.get("groups", [])
    print(f"策略组共 {len(groups)} 个，规则共 {len(summary.get('rules', []))} 条")
    limit_text = str(auto_max) if auto_max > 0 else "不限"
    print(f"自动选择上限 {limit_text}（超过会提示）\n")
    name_width = max((display_width(group["name"]) for group in groups), default=0) + 2
    header = pad("策略组", name_width) + "  类型        成员  备注"
    print(header)
    print("-" * (name_width + 28))
    for group in sorted(groups, key=lambda item: (-group_member_count(item), item["name"])):
        notes: list[str] = []
        if (
            group.get("name") == AUTO_GROUP_NAME
            and group.get("type") == "url-test"
            and auto_max > 0
            and len(group.get("proxies", [])) > auto_max
        ):
            notes.append(f"超过上限 {auto_max}")
        if group["name"].startswith(mo.FAILOVER_PREFIX):
            notes.append("故障转移子组")
        if not group.get("proxies") and not group.get("use"):
            notes.append("空组")
        if group.get("use"):
            notes.append("provider")
        print(
            pad(group["name"], name_width)
            + "  "
            + pad(group.get("type", ""), 10)
            + "  "
            + f"{group_member_count(group):>4}  "
            + "，".join(notes)
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="只读体检生成的覆盖脚本")
    parser.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT, help="要体检的 JS 文件")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="生成产物时使用的规则 YAML")
    parser.add_argument("--nodes", type=int, default=40, help="每个地区造多少个假节点，默认 40")
    parser.add_argument("--json", action="store_true", help="输出 JSON 而不是表格")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    artifact = args.artifact.expanduser()
    if not artifact.exists():
        print(
            f"找不到要体检的文件: {artifact}\n先生成一次：python merge_override.py --offline",
            file=sys.stderr,
        )
        return 1
    try:
        options = load_options(args.rules.expanduser(), None, None)
        source = artifact.read_text(encoding="utf-8")
        options = extract_artifact_settings(source, options)
        summary = run_artifact(artifact, max(1, args.nodes))
    except (mo.MergeError, OSError, UnicodeError, RuntimeError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    problems = inspect(summary, options.auto_select_max, options.drop_name_tokens)
    if args.json:
        print(
            json.dumps(
                {
                    "groups": summary.get("groups", []),
                    "rules": summary.get("rules", []),
                    "problems": problems,
                    "autoSelectMax": options.auto_select_max,
                    "dropNameTokens": list(options.drop_name_tokens),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print_table(summary, options.auto_select_max)
        print()
        if problems:
            print("发现问题：")
            for item in problems:
                print(f"  - {item}")
        else:
            print("没发现问题：没有空组、没有重名、也没混进入口类条目")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
