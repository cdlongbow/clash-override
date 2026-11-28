# 日本手动节点组技术设计

功能名称：manual-japan-group
更新日期：2026-11-28

## 描述

在生成脚本的策略组构建阶段，从已有 `JP日本` 组复制成员，生成 `日本手动` 手动选择组，并将组名加入「默认节点」的可选列表。现有 `JP日本` 自动测速组和自定义规则保持原样。

## 架构

脚本仍由 `merge_override.py` 通过文本锚点注入 JavaScript。新增逻辑位于功能策略组模板中，在地区组和故障转移组构建完成后执行：

1. 查找 `generatedRegionGroups` 中的 `JP日本` 组。
2. 当该组存在且成员非空时，将 `日本手动` 加入 `functionalGroups`。
3. 将 `日本手动` 名称记录到 `manualRegionGroupNames`。
4. 「默认节点」组通过展开 `manualRegionGroupNames` 接入新增组。

## 组件与接口

- `merge_override.py` 的 `FUNCTIONAL_GROUPS_NEW`：新增日本手动组生成逻辑。
- `merge_override.py` 的 `DEFAULT_NODE_NEW`：在默认节点列表中加入 `manualRegionGroupNames`。
- `tests/test_merge_override.py`：验证有日本节点和无日本节点两种生成结果。
- `tests/test_artifact_smoke.py`：验证已提交产物中日本手动组、成员关系和默认节点入口。
- `README.md`：说明新增策略组。

## 数据模型

新增 JavaScript 数组 `manualRegionGroupNames`，保存实际生成的手动地区组名称。当前仅包含 `日本手动`。

## 正确性约束

- `日本手动` 的成员必须与 `JP日本` 完全一致。
- `日本手动` 类型必须为 `select`。
- 无日本节点时不生成空组。
- 现有规则目标和 `JP日本` 组类型保持不变。
- 产物策略名保持全局唯一。

## 错误处理

沿用现有锚点替换失败即报错的机制。上游脚本结构变化导致无法定位策略组构建位置时，构建失败并提示远程脚本格式可能已变。

## 测试策略

- 单元测试验证生成代码包含日本手动组逻辑。
- Node 测试验证有日本节点时组成员一致，无日本节点时省略该组。
- 产物冒烟测试验证真实生成脚本中组类型、成员和默认节点入口。
- 运行完整 pytest、JS 语法检查和产物体检。

## 参考

- `merge_override.py`
- `tests/test_merge_override.py`
- `tests/test_artifact_smoke.py`
- `README.md`
