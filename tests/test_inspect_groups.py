from pathlib import Path

import pytest

import inspect_groups as ig
import merge_override as mo


def test_leading_token_handles_spaces_and_punctuation():
    assert ig.leading_token(" Direct Ad | x1.5 ") == "direct"
    assert ig.leading_token("直连|双线") == "直连"
    assert ig.leading_token("HK-01") == "hk"
    assert ig.leading_token("   ") == ""


def test_inspect_reports_duplicate_empty_and_leftover_groups():
    summary = {
        "groups": [
            {"name": "自动选择", "type": "url-test", "proxies": ["Direct Ad", "Keep"]},
            {"name": "自动选择", "type": "url-test", "proxies": ["Keep"]},
            {"name": "空组", "type": "select", "proxies": []},
        ]
    }
    problems = ig.inspect(summary, auto_max=80)
    assert any("策略组重名" in problem for problem in problems)
    assert any("成员为空" in problem for problem in problems)
    assert any("入口类条目" in problem for problem in problems)


def test_inspect_auto_limit_only_applies_to_auto_group():
    summary = {
        "groups": [
            {"name": "自动选择", "type": "url-test", "proxies": ["A", "B"]},
            {"name": "JP日本", "type": "url-test", "proxies": ["A", "B", "C"]},
        ]
    }
    problems = ig.inspect(summary, auto_max=1)
    assert len(problems) == 1
    assert "自动选择" in problems[0]


def test_inspect_zero_auto_limit_means_unlimited():
    summary = {
        "groups": [
            {"name": "自动选择", "type": "url-test", "proxies": ["A", "B", "C"]},
        ]
    }
    assert ig.inspect(summary, auto_max=0) == []


def test_inspect_accepts_provider_only_group():
    summary = {
        "groups": [
            {"name": "自动选择", "type": "url-test", "proxies": [], "use": ["provider-a"]},
        ]
    }
    assert ig.inspect(summary, auto_max=80) == []
    assert ig.group_member_count(summary["groups"][0]) == 1


def test_inspect_uses_custom_drop_tokens():
    summary = {
        "groups": [
            {"name": "默认节点", "type": "select", "proxies": ["Ad Node", "Keep"]},
        ]
    }
    assert ig.inspect(summary, auto_max=80, drop_name_tokens=("ad",)) == [
        "策略组 默认节点 仍混进入口类条目: Ad Node"
    ]


def test_extract_artifact_settings_overrides_fallback():
    source = """
const autoSelectMax = 12
const dropNameTokens = ["ad", "direct"]
const dropProxyTypes = ["direct", "reject"]
"""
    fallback = mo.MergeOptions(auto_select_max=80)
    options = ig.extract_artifact_settings(source, fallback)
    assert options.auto_select_max == 12
    assert options.drop_name_tokens == ("ad", "direct")
    assert options.drop_proxy_types == ("direct", "reject")


def test_extract_artifact_settings_keeps_fallback_when_missing():
    fallback = mo.MergeOptions(auto_select_max=7, drop_name_tokens=("ad",))
    assert ig.extract_artifact_settings("const other = 1", fallback) == fallback


def test_load_options_reads_custom_yaml(tmp_path: Path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\nauto_select_max: 9\ndrop_name_tokens: [AD]\n",
        encoding="utf-8",
    )
    options = ig.load_options(rules, None, None)
    assert options.auto_select_max == 9
    assert options.drop_name_tokens == ("ad",)


def test_print_table_handles_empty_groups(capsys: pytest.CaptureFixture[str]):
    ig.print_table({"groups": [], "rules": []}, auto_max=0)
    output = capsys.readouterr().out
    assert "策略组共 0 个" in output
    assert "自动选择上限 不限" in output


def test_main_missing_artifact_returns_one(tmp_path: Path):
    assert ig.main(["--artifact", str(tmp_path / "missing.js")]) == 1


def test_main_missing_node_returns_two(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    artifact = tmp_path / "artifact.js"
    artifact.write_text("function main(config) {}", encoding="utf-8")
    monkeypatch.setattr(ig.shutil, "which", lambda _name: None)
    assert ig.main(["--artifact", str(artifact)]) == 2
