# PolicyDiff

MoonBit 网络访问策略语义差异分析与反例生成工具。

当前是可运行的原型，暂用名称 PolicyDiff，支持读取两份 JSON 策略并比较。核心计算、JSON 校验、解释器和测试均由 MoonBit 实现，无第三方包依赖。

## 先运行看看

在 Windows 下双击根目录的 **run-compare.cmd**，比较 `examples/before.json` 和 `examples/after.json`。你可以修改这两个文件、保存后再次运行，查看自己的规则变化。**run-demo.cmd** 仍保留原来的内置算法演示。

也可以在此文件夹打开 PowerShell：

```powershell
.\scripts\policy.ps1 validate examples/before.json
.\scripts\policy.ps1 compare examples/before.json examples/after.json
.\scripts\policy.ps1 compare examples/before.json examples/after.json --json
.\scripts\moon.ps1 run cmd/demo
.\scripts\moon.ps1 test
.\scripts\moon.ps1 check
```

本机官方 MoonBit 工具链安装在项目之外的 `D:\develop\MoonBit-tools`。已配置当前用户的 `MOON_HOME` 和命令搜索路径；重新打开终端后可以直接使用 `moon`。项目脚本通过环境变量、用户配置或命令搜索路径查找工具链，没有写死本机安装路径。运行演示和测试不需要联网、硬件或启动网络服务。

演示的关键预期结果：

```text
新增阻断：192.168.1.0 ～ 192.168.1.127，访问 192.168.1.20 的 TCP 1883
新增放行：无
修改后的放行规则：部分遮挡
交换两条新规则后：与旧策略行为等价
运算预算为零：未知，分析未完成
```

自动反例取差异区域的最小坐标，因此可能出现来源地址 `.0`、端口 `0`。这些是本模型内合法的数值，不意味着它们是实际设备可用的主机或服务。

## 当前已经实现

- 五字段数据包：来源/目标 IPv4、TCP/UDP、来源/目标端口。
- 顺序匹配、首条命中生效、显式默认动作。
- 独立的逐包解释器，返回动作、规则 ID 和从 1 开始的规则位置。
- IPv4 与规范 CIDR 解析，闭区间校验，重复/空规则 ID 校验。
- 四维区间盒子的精确交集和减法。
- 新增阻断、新增放行的完整区域计算，以及每个非空方向的一个具体反例。
- 完全遮挡、部分遮挡、未遮挡；缩小分析范围时另有 OutsideDomain 状态。
- 运算和碎片预算；中断时丢弃部分结果，返回 Unknown 和 complete=false。
- 自定义 JSON v1 格式、必填与未知字段校验、重复 JSON 键拒绝。
- 文件校验和比较命令，支持文本/JSON 报告、预算选项及明确退出码。

这里的“完整”仅指成功计算完本次明确声明的分析范围。默认范围是全部 IPv4 数值、端口 0～65535，以及 TCP/UDP；传入缩小的 domain 时，等价性和遮挡都只针对该范围，返回值中保留这个范围。

尚未实现厂商配置导入、差异区域合并、增量分析及大规模性能保证。文件命令使用 native 目标和官方标准库的实验性文件接口；核心算法仍可独立使用。资源预算是运算次数和单个盒子集合大小的上限，不是总内存或墙钟时间的硬限制。

具体格式、三组示例和退出码见 [JSON 与命令行说明](docs/json-format.md)。核心测试默认目标为 29 项；native 下另有 1 项实验生成器测试，共 30 项，已全部通过。另有 14 项文件与退出码集成检查；详见验证记录。

已完成分阶段测量与第一轮集合算法优化。相同的 49 组输入和预算配置，完整完成由 28 组增至 34 组；默认预算下 16 条和 24 条交叉规则的测试现在能完成。复杂难例仍可能返回未知，部分难例到中断的耗时反而更长；前后 490 个进程的交错对照见 [优化报告](docs/optimization.md)。重新运行当前性能实验可执行 `.\scripts\benchmark.ps1`（需要 Python）；原始数据和复现方法保存在 `benchmarks/`。

## 文件在哪里

| 文件 | 用途 |
| --- | --- |
| `docs/v0-scope.md` | 语义和验收草案 |
| `docs/validation.md` | 本次实测结果、覆盖范围与限制 |
| `docs/algorithm.md` | 算法步骤、正确性依据和复杂度风险 |
| `docs/json-format.md` | JSON 格式、命令、退出码和三组场景 |
| `docs/performance.md`、`benchmarks/` | 性能边界、实验方法和原始结果 |
| `docs/optimization.md`、`optimization_wbtest.mbt` | 优化对照、索引与精确覆盖回归测试 |
| `model.mbt` | 数据模型、输入校验、IPv4/CIDR、逐包解释器 |
| `sets.mbt` | 集合运算和预算控制 |
| `analysis.mbt` | 遮挡、差异、反例和结果类型 |
| `analysis_wbtest.mbt` | 穷举对照、边界及验收测试 |
| `policy_json.mbt`、`input_wbtest.mbt` | JSON 解析校验与输入层测试 |
| `cli.mbt`、`report.mbt`、`cmd/policy/` | 命令参数、结果报告与文件入口 |
| `examples/` | 三组可修改的策略文件 |
| `cmd/bench/`、`scripts/benchmark.*` | MoonBit 合成策略与分析计时、实验编排 |
| `demo.mbt`、`cmd/demo/` | 可直接运行的案例 |
| `pkg.generated.mbti` | 工具生成的公开接口列表 |

## 在其他电脑上运行

工具链、安装缓存和 `_build/` 编译产物不应提交到仓库。工具链及本次下载缓存已移到项目之外；`.gitignore` 仍保留工具目录的忽略规则。在其他电脑上可按 [MoonBit 官方下载说明](https://www.moonbitlang.com/download) 安装工具链，再运行 `moon test`、`moon check` 和 `moon run cmd/demo`。Windows 用户也可使用上述项目脚本。

本次实际验证的版本见验证记录。项目模块名为 `QLULQ2/policydiff`，尚未发布到 Mooncakes；历史实验保留当时的模块名和源码哈希。

项目需求由参赛者确定，Codex 协助实现、测试与文档整理；项目申报说明由参赛者独立完成。当前尚未添加开源许可证，正式参赛前需选定并补充 LICENSE。
