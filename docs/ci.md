# 自动检查与本地复现

GitHub Actions 配置见 [.github/workflows/ci.yml](../.github/workflows/ci.yml)。主分支 push、pull request 和手动触发会运行检查；当前结果以 [Actions 页面](https://github.com/QLULQ2/moonbit-policydiff/actions) 的实际执行记录为准，配置存在不等于运行已成功。

## 检查矩阵

| 环境 | 目标 | 检查 |
| --- | --- | --- |
| Ubuntu 24.04 | wasm、wasm-gc、js、native | 格式、无警告检查、对应目标的测试 |
| Ubuntu 24.04 | native | 文件 CLI 构建、14 项集成检查、4 组场景验收 |
| Windows 2022 | native | 格式、无警告检查、测试、CLI 构建、集成和场景验收 |

工具链固定为 `1.0.0-rc2+ca74ebe6d`，通过 MoonBit 官方安装器获取；每次运行打印完整工具链、Python 和适用的 Node 版本。checkout、setup-python 与运行产物上传操作固定到提交，不使用仓库秘密或部署权限。

测试和 CLI 入口仅进行本地计算与文件读写。性能实验不在每次提交时执行，避免把共享运行器上的耗时波动当作产品正确性结果。

## 本地复现

安装相同工具链，在项目根目录运行：

```shell
moon fmt --check
moon check --target all --deny-warn
moon test --target all
moon build --target native cmd/policy
python scripts/check_cli.py
python scripts/check_scenarios.py
```

JavaScript 测试需要 Node，两个 Python 检查脚本需要 Python 3.10+。当前测试数为 wasm/wasm-gc/js 各 29 项、native 30 项；数量是本版本记录，随新增测试改变。

`check_scenarios.py` 使用 [examples/scenarios.json](../examples/scenarios.json) 中人工列出的期望值，核对完整差异区域、状态和命中规则，并生成 `_build/scenario-evidence.json`。CI 在 native 作业中上传该证据，执行失败则仍以失败状态报告，不把失败或未知计作通过。
