#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
DEFAULT_PINS = ROOT / "resource_pins.json"
REQUEST_TIMEOUT = 15
REQUEST_HEADERS = {"User-Agent": "clash-override-resource-updater/1.0"}


def fetch_resource_value(item: dict, timeout: int = REQUEST_TIMEOUT) -> str:
    repo = item["repo"]
    kind = item["kind"]
    if kind == "commit":
        url = f"https://api.github.com/repos/{repo}/commits/{item['ref']}"
        field = "sha"
    elif kind == "release":
        url = f"https://api.github.com/repos/{repo}/releases/latest"
        field = "tag_name"
    else:
        raise ValueError(f"不支持的资源类型: {kind}")
    response = requests.get(url, timeout=timeout, headers=REQUEST_HEADERS)
    response.raise_for_status()
    value = response.json().get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"资源 {repo} 未返回有效的 {field}")
    return value.strip()


def update_pins(path: Path = DEFAULT_PINS) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    resources = data.get("resources")
    if not isinstance(resources, dict) or not resources:
        raise ValueError("resource_pins.json 缺少 resources 映射")
    changed: list[str] = []
    for name, item in resources.items():
        value = fetch_resource_value(item)
        if value != item["value"]:
            changed.append(f"{name}: {item['value']} -> {value}")
            item["value"] = value
    if changed:
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    return changed


def main() -> int:
    try:
        changed = update_pins()
    except (OSError, ValueError, requests.RequestException) as exc:
        print(f"更新资源锁定失败: {exc}", file=sys.stderr)
        return 1
    if changed:
        print("资源版本已更新:")
        for item in changed:
            print(f"  - {item}")
    else:
        print("资源版本已是最新")
    return 0


if __name__ == "__main__":
    sys.exit(main())
