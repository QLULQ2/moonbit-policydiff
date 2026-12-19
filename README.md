# PolicyDiff

使用 MoonBit 实现的网络 ACL（访问控制规则）语义差异分析与反例生成工具。

输入修改前后的两份 JSON 策略，PolicyDiff 找出新增阻断、新增放行和规则遮挡，并生成具体数据包，解释两边分别命中了哪条规则。适用于访问规则变更检查、策略回归测试，以及顺序匹配规则的教学与实验。

核心库和文件命令行工具均由 MoonBit 实现，只依赖 MoonBit 标准库。当前提供单组、无状态、首条命中生效的策略模型；结论针对配置表达的行为，不代表真实网络一定能够连接。

## 一个规则变更案例

某服务器 `192.168.1.20` 的 TCP 1883 端口原本允许整个网段访问。修改后，在放行规则之前插入半个网段的拒绝规则：

| 顺序 | 修改前 | 修改后 |
| --- | --- | --- |
| 1 | 允许来源 `192.168.1.0/24` | 拒绝来源 `192.168.1.0/25` |
| 2 | — | 允许来源 `192.168.1.0/24` |
| 默认动作 | 拒绝 | 拒绝 |

两份策略中的规则均匹配同一目标地址、TCP 1883，来源端口不限。分析结果为：

```text
新增阻断：192.168.1.0 ～ 192.168.1.127 → 192.168.1.20:1883 / tcp
新增放行：无

反例：192.168.1.0:0 → 192.168.1.20:1883 / tcp
修改前：允许，命中 old-allow（第 1 条）
修改后：拒绝，命中 new-deny（第 1 条）

修改后的 new-allow 规则被部分遮挡。
```

这是对实际报告的节选。反例从差异区域选取最小坐标，因此可能使用网段首地址或端口 0；这些值属于策略模型的数值域。将修改后的两条规则交换顺序，工具会判定两份策略行为等价，并指出拒绝规则被完全遮挡。

## 从源码运行

先安装 [MoonBit 工具链](https://www.moonbitlang.com/download)，确认 `moon version` 可用。当前验证使用 Moon `0.1.20261207`、core `1.0.0-rc2+ca74ebe6d`，环境为 Windows x86_64；文件 CLI 使用 native 目标和标准库的实验性 `async/fs` 接口。

```shell
git clone https://github.com/QLULQ2/moonbit-policydiff.git
cd moonbit-policydiff

# 校验策略格式与字段
moon run --target native cmd/policy -- validate examples/before.json

# 比较两份策略，输出区域、反例和规则遮挡
moon run --target native cmd/policy -- compare examples/before.json examples/after.json

# 查询单个数据包的动作与命中规则
moon run --target native cmd/policy -- trace examples/after.json examples/packet.json --json

# 解释一条规则被哪些前置规则实际遮挡
moon run --target native cmd/policy -- shadow examples/shadow-union/policy.json target --json

# 输出完整 JSON 报告
moon run --target native cmd/policy -- compare examples/before.json examples/after.json --json
```

Windows 用户也可以双击 [run-compare.cmd](run-compare.cmd)，或在项目根目录运行 `scripts/policy.ps1`。这些入口会先构建再运行；脚本通过环境变量或命令搜索路径查找工具链。Python 仅用于额外集成检查和实验编排，日常校验与比较不需要 Python。

比较结果不等价时，程序正常返回退出码 `1`；等价返回 `0`，输入或运行错误返回 `2`，预算耗尽返回 `3`。完整命令、预算选项和报告字段见 [JSON 格式与命令行说明](docs/json-format.md)。

## 使用自己的策略

每份策略显式指定默认动作；规则按数组顺序执行，第一条匹配规则决定结果。下面是一份完整有效的输入：

```json
{
  "version": 1,
  "default": "deny",
  "rules": [
    {
      "id": "allow-mqtt",
      "src": "192.168.1.0/24",
      "dst": "192.168.1.20",
      "protocol": "tcp",
      "sport": [0, 65535],
      "dport": [1883, 1883],
      "action": "allow"
    }
  ]
}
```

地址使用单个 IPv4 或规范 CIDR；协议为 `tcp`、`udp` 或 `any`（只包含 TCP/UDP）；端口使用包含两端的整数区间。所有字段必填，未知字段、重复 JSON 键和非法范围会被拒绝。

仓库包含三组可直接修改的场景：

| 用途 | 修改前 / 修改后 | 可核对的结果 |
| --- | --- | --- |
| 检查规则顺序导致的阻断 | [before](examples/before.json) / [after](examples/after.json) | 半个网段新增阻断，后面的放行规则部分遮挡 |
| 检查端口范围扩大 | [before](examples/port-open/before.json) / [after](examples/port-open/after.json) | TCP 1884 新增放行，1883 保持允许 |
| 检查策略重构是否改变行为 | [before](examples/equivalent-split/before.json) / [after](examples/equivalent-split/after.json) | 一个 /24 拆成两个 /25，行为等价 |

每组的完整过程见 [场景说明](examples/README.md)，包括输入、命令、预期区域与解释。另提供 [AWS 官方网络 ACL 示例的手工映射](examples/aws-nacl/README.md)，记录来源、字段对应关系和不支持的语义；它不是生产环境配置或 AWS 导入功能。

[有限样本遗漏案例](examples/sample-gap/README.md) 展示另一处边界：仅检查 `.10`、`.200` 两个来源时没有观察到变化，集合分析却能找到未列入样本的 `.173` 新增阻断。它比较同一网络模型的不同检查范围，不是对其他权限引擎的运行对照。

[联合遮挡案例](examples/shadow-union/README.md) 解释两个 /25 如何共同覆盖后面的 /24 规则，给出实际截走流量的规则、完整区域及代表包。已被更早规则覆盖的前置规则不会被误列为实际来源；这不等于自动删除建议。

## 库接口

核心接口包括 `parse_policy`、`interpret`、`analyze`、`explain_rule` 和报告函数。`interpret` 对单个数据包返回动作与命中规则，`analyze` 返回双向差异区域、反例、遮挡状态和计算完整性；`explain_rule` 单独计算指定规则的实际遮挡来源与仍可到达的区域。

可直接运行两个完整示例：

```shell
moon run --target native examples/library
moon run --target native examples/packet-trace
```

第一个直接构造策略并输出差异报告，第二个查询具体数据包的命中规则；也可使用 wasm、wasm-gc 或 js 目标。独立项目的本地依赖配置与结果处理见 [库使用说明](docs/library.md)。

在当前模块的子包中导入核心库：

```text
import {
  "QLULQ2/policydiff" @policy,
}
```

下面展示默认动作从拒绝改为允许的最小调用：

```mbt
fn main {
  let before : @policy.Policy = { rules: [], default_action: Deny }
  let after : @policy.Policy = { rules: [], default_action: Allow }
  let result = try! @policy.analyze(before, after)
  println(@policy.report_text(result, before, after))
}
```

示例输入固定，因此使用 `try!`；应用接收外部输入时应处理 `InputError`。完整接口见 [pkg.generated.mbti](pkg.generated.mbti)。模块尚未发布到 Mooncakes，目前从源码使用。

## 验证结果

在仓库根目录执行：

```shell
moon fmt --check
moon check --target native
moon test --target all
moon build --target native cmd/policy
python scripts/check_cli.py
python scripts/check_scenarios.py
python scripts/check_verifier.py
python scripts/check_shadow.py
python scripts/check_package.py --target all
```

- 本机验证中，wasm、wasm-gc、JavaScript 各 41 项测试通过，native 42 项通过；native 测试中包含 1 项额外的实验生成器测试。JavaScript 目标需要 Node，额外的 24 项原有 CLI 集成检查和 14 项遮挡命令检查需要 Python。
- 96 对确定性构造的策略，每对穷举完整的 512 个数据包小域，共 49,152 次对照，检查集合分析与独立逐包解释器是否一致。
- 索引减法另与线性减法、直接成员判断对照；覆盖整数边界、规则联合遮挡、严格 JSON 校验和预算中断。
- 差异反例使用独立解释器复核。小域穷举是实现证据，不是对任意策略的形式化证明。
- 5 组场景有可审查的完整区域期望值，并用独立 Python 解释器复核反例与 23 个选定数据包；有限样本案例额外确认两个样本的动作均不变。场景报告写到 `_build/scenario-evidence.json`。
- 打包检查核对实际源码 ZIP 的文件内容与许可文件，再在仓库之外创建独立调用项目，从解包内容编译和运行两个库示例；四目标共 8 次运行，结果写到 `_build/package-evidence.json`。
- 提供不依赖 MoonBit 的 [独立反例检查器](docs/witness-verification.md)，核对数据包动作和命中规则；15 项检查覆盖正常报告和被篡改的反例。它只复核具体差异，不认证完整区域或等价性。
- 遮挡解释对 64 份确定性策略的每条规则，在完整的 512 包小域逐一核对区域归属；文件检查另用独立 Python 解释器复核代表包与选定切片，结果保存到 `_build/shadow-evidence.json`。

公开自动检查覆盖 Linux 四个目标和 Windows native，并保存场景证据。[检查配置与复现方法](docs/ci.md) · [GitHub Actions 实际运行记录](https://github.com/QLULQ2/moonbit-policydiff/actions)。是否云端通过以具体运行结果为准。

详细命令、环境和覆盖范围见 [验证记录](docs/validation.md)。性能实验包含 49 组输入与预算配置，并保留原始样本及前后对照。规则的重叠结构会显著影响成本，不能仅用规则条数描述处理能力；数据、复现方法和限制见 [优化报告](docs/optimization.md) 与 [实验说明](benchmarks/README.md)。

## 能力边界

| 项目 | 当前约定 |
| --- | --- |
| 数据包模型 | 来源 IPv4、目标 IPv4、TCP/UDP、来源端口、目标端口 |
| 执行语义 | 单组有序规则，首条命中，显式默认 allow/deny |
| 差异 | 新增阻断、新增放行；动作相同而命中规则不同不算行为差异 |
| 遮挡 | 未遮挡、部分遮挡、完全遮挡；库接口缩小分析域时另有 outside_domain |
| 完整性 | 计算完成后才判定等价；预算耗尽返回 unknown、complete=false |

默认分析域为全部 IPv4 数值、TCP/UDP 和端口 0～65535。CLI 可用 `--domain` 指定范围，库接口也可传入更小的 domain，此时所有结论只针对该域，结果中保留范围。预算耗尽时丢弃部分结果，空差异数组不能解释为等价。预算限制运算计数与单集合盒子数，不是进程总内存或运行时间的硬上限。

当前不包含 IPv6、ICMP、NAT、连接跟踪、路由或拓扑分析，以及厂商配置导入。请求与返回方向独立判断。服务状态、身份认证和实际链路不属于此模型；工具不修改防火墙，也不发送网络探测流量。尚未进行真实设备互操作验证或建立生产规模保证。

## 文档与来源

- [策略语义](docs/v0-scope.md) · [算法与正确性依据](docs/algorithm.md)
- [输入格式与 CLI](docs/json-format.md) · [验证记录](docs/validation.md)
- [库使用与打包验证](docs/library.md)
- [独立反例复核](docs/witness-verification.md)
- [规则遮挡解释](docs/shadow-explanation.md)
- [性能基线](docs/performance.md) · [优化对照](docs/optimization.md)
- [相关工作与参考来源](docs/references.md) · [开发说明](docs/development.md)
- [与应用权限策略工具的定位比较](docs/related-work.md)
- [依赖与资料声明](THIRD_PARTY.md) · [自动检查](docs/ci.md)

网络策略验证和语义差异分析已有成熟研究。PolicyDiff 是限定策略模型下的 MoonBit 实现，当前未声称提出新的网络验证理论或复现相关系统的全部能力。

## 许可证

项目采用 [Apache License 2.0](LICENSE)。版权与项目声明见 [NOTICE](NOTICE)，依赖和参考资料说明见 [THIRD_PARTY.md](THIRD_PARTY.md)。
