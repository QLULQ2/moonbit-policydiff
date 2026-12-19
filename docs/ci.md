# 自动检查与本地复现

GitHub Actions 配置见 [.github/workflows/ci.yml](../.github/workflows/ci.yml)。主分支 push、pull request 和手动触发会运行检查；当前结果以 [Actions 页面](https://github.com/QLULQ2/moonbit-policydiff/actions) 的实际执行记录为准，配置存在不等于运行已成功。

## 检查矩阵

| 环境 | 目标 | 检查 |
| --- | --- | --- |
| Ubuntu 24.04 | wasm、wasm-gc、js、native | 格式、无警告检查、对应目标的测试 |
| Ubuntu 24.04 | native | 文件 CLI 构建、24 项原有集成检查、5 组场景、15 项反例复核检查、14 项遮挡命令检查 |
| Ubuntu 24.04 | 四个目标分别执行 | 打包清单检查、解包后独立项目编译运行两个库示例 |
| Windows 2022 | native | 格式、无警告检查、测试、CLI 构建、集成和场景验收 |
| Windows 2022 | native | 同样执行打包与独立项目调用检查 |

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
python scripts/check_verifier.py
python scripts/check_shadow.py
python scripts/check_package.py --target all
```

JavaScript 测试需要 Node，额外的 Python 检查脚本需要 Python 3.10+。当前测试数为 wasm/wasm-gc/js 各 41 项、native 42 项；数量是本版本记录，随新增测试改变。

`check_scenarios.py` 使用 [examples/scenarios.json](../examples/scenarios.json) 中人工列出的期望值，核对完整差异区域、状态和命中规则，并生成 `_build/scenario-evidence.json`。CI 在 native 作业中上传该证据，执行失败则仍以失败状态报告，不把失败或未知计作通过。

`check_package.py` 实际执行 `moon package`，核对源码包、许可证及文件内容，再在临时工作区用解包后的库编译运行独立调用项目。Linux 每个目标各运行两个示例，Windows 运行 native 的两个示例；结果保存在各作业的 `package-evidence-*` 产物中。它不发布软件包，具体范围和限制见 [库使用说明](library.md)。

native 作业还运行 `check_verifier.py`：在临时目录用只依赖 Python 标准库的脚本核对真实反例，并确认修改数据包、规则、动作或范围会失败。15 项检查包括等价/未知报告不会被认证为等价，范围见 [独立复核说明](witness-verification.md)。

`check_shadow.py` 在两个系统的 native 作业中执行 14 项遮挡命令检查，包括联合遮挡、已遮挡前置规则不被误列、范围限制、预算中断、中文路径、文字输出及错误退出码。独立 Python 解释器复核代表包与选定切片的区域归属；`shadow-evidence-linux/windows` 保存 `_build/shadow-evidence.json` 中的 9 份报告。范围与限制见 [遮挡解释](shadow-explanation.md)。
