# JSON 策略格式 v1 与命令行

## 实际使用

双击根目录 `run-compare.cmd`，比较 `examples/before.json` 和 `examples/after.json`。用文本编辑器修改这两个文件，保存后再次运行，即可查看你修改的规则产生的行为差异。

也可以在项目根目录打开 PowerShell，运行：

```powershell
# 校验一份策略
.\scripts\policy.ps1 validate examples/before.json

# 比较两份策略，输出中文说明和具体反例
.\scripts\policy.ps1 compare examples/before.json examples/after.json

# 输出完整的机器可读报告
.\scripts\policy.ps1 compare examples/before.json examples/after.json --json

# 主动测试预算耗尽
.\scripts\policy.ps1 compare examples/before.json examples/after.json --max-operations 0
```

脚本在项目根目录运行，文件相对路径相对于项目根目录解析。带空格的路径加引号，也支持绝对路径。构建信息发往标准错误，正常报告发往标准输出，因此 `--json` 可重定向保存。Windows PowerShell 5 的重定向默认可能使用 UTF-16，保存后供其他程序使用时应明确选择 UTF-8。

## 完整例子

文件为 UTF-8 JSON，建议保存为不带 BOM 的 UTF-8。JSON 不支持注释。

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

## 字段约定

| 位置 | 字段 | 允许的值 |
| --- | --- | --- |
| 策略 | version | 整数字面量 `1` |
| 策略 | default | `"allow"` 或 `"deny"` |
| 策略 | rules | 规则数组，可为空；数组顺序就是执行顺序 |
| 规则 | id | 非空字符串，同份策略内唯一；两份策略之间可相同 |
| 规则 | src、dst | 单个 IPv4 或规范 CIDR；任意地址为 `"0.0.0.0/0"` |
| 规则 | protocol | `"tcp"`、`"udp"`、`"any"`；any 只包含 TCP/UDP |
| 规则 | sport、dport | 两个整数 `[下端点, 上端点]`，包含两端，范围 0～65535 |
| 规则 | action | `"allow"` 或 `"deny"` |

所有字段均必填。未知字段和任意层级的重复键均报错，避免拼写错误或不支持的条件被忽略。

端口必须使用非负十进制整数字面量；不接受字符串、小数、指数和负零，例如 `"1883"`、`1883.0`、`1e3`、`-0`。这样不会把高精度小数经过浮点舍入后误当作整数。

IPv4 八位组不接受前导零。CIDR 的主机位必须为零，例如 `192.168.1.10/24` 应改成 `192.168.1.0/24`；一个主机可写 `192.168.1.10` 或 `192.168.1.10/32`。策略按数值范围匹配，不剔除网段首尾地址或端口 0。

## 三组可修改的场景

| 文件 | 场景 | 预期 |
| --- | --- | --- |
| `examples/before.json` 与 `examples/after.json` | 在网段放行前，插入半网段拒绝 | 新增阻断；后面的放行规则部分遮挡 |
| `examples/port-open/before.json` 与 `after.json` | 放行目标端口从 1883 扩大为 1883～1884 | 1884 新增放行 |
| `examples/equivalent-split/before.json` 与 `after.json` | 一个 /24 放行拆成两个 /25 放行 | 行为等价，文本和规则 ID 可以不同 |

建议先把第一组 after.json 的拒绝规则移到放行规则后面，再比较：应变为等价，并发现拒绝规则完全遮挡。

## 查询具体数据包

`trace` 读取一份策略和一个五字段数据包，返回动作、规则 ID 和从 1 开始的位置。没有命中规则时使用默认动作，规则字段为 null。

```shell
moon run --target native cmd/policy -- trace examples/after.json examples/packet.json --json
```

数据包格式见 [packet.json](../examples/packet.json)：src、dst 必须是单个 IPv4，protocol 仅为 tcp 或 udp，sport、dport 为单个 0～65535 整数字面量。五字段均必填，未知与重复字段报错，不接受网段、端口范围或 any 协议。

查询成功返回 0，无论动作为 allow 还是 deny；错误返回 2。它只解释这个数据包的策略行为，不判定完整策略等价，也不发送网络探测。`parse_packet`、`packet_trace_json` 和 `packet_trace_text` 同时作为库接口提供。

## 解释单条规则的遮挡

```shell
moon run --target native cmd/policy -- shadow examples/shadow-union/policy.json target --json
```

shadow 接收策略文件和规则 ID，支持 `--domain` 与两种预算选项。完成返回 0，输入错误返回 2，预算不足返回 3；完全遮挡仍是成功的计算结果。独立报告使用 `shadow_report_version=1`，包括实际截走流量的前置规则、区域、代表包，以及仍可到达目标规则的区域。详细语义和字段见 [遮挡解释](shadow-explanation.md)，不改变下面 compare 报告的版本与字段。

## 退出码与预算

比较命令可添加 `--domain DOMAIN.json`，格式见 [domain.json](../examples/domain.json)：src、dst 为规范 CIDR 或单个 IPv4；sport、dport 为闭区间。所有四字段必填，不允许未知字段。协议域仍包含 TCP 和 UDP。

```shell
moon run --target native cmd/policy -- compare examples/before.json examples/after.json --domain examples/domain.json --json
```

这个例子的来源范围为 `.128～255`，两份策略在此域内等价，但在完整域中不等价。报告中的 domain 总是保留实际范围；文字输出也注明“仅对此范围有效”。预算耗尽时仍保留范围、返回未知。输入合法不代表完整域等价。库接口 `parse_domain` 提供相同的严格解析。

| 退出码 | 含义 |
| --- | --- |
| 0 | 校验通过、单包查询/遮挡解释完成，或比较结果等价 |
| 1 | 不等价，发现行为差异；这是正常的分析结果 |
| 2 | 文件读取、输入校验、命令参数或运行错误；错误信息在标准错误 |
| 3 | 预算耗尽，结果未知且不完整 |

比较命令支持 `--max-operations N` 和 `--max-boxes N`，默认分别为 1000000、100000；参数范围为 0～2147483647。选项写在文件路径之后。max-boxes 限制单个集合长度，不能当作整个进程的内存上限。

## JSON 报告

`report_version` 为 1。报告包括 `verdict`、`complete`、分析域、两个方向的区域、反例、两份策略每条规则的遮挡状态，以及运算统计。

地址区域输出为 `[起始地址, 结束地址]`；端口区域输出为数值闭区间。区域可能是输入 CIDR 切割后的范围，因此不强行输出为单个 CIDR。反例中的 `before`、`after` 各有 action、rule_id、position；命中默认动作时后两项为 null，规则位置从 1 开始。

遮挡状态为 `unshadowed`（未遮挡）、`partial`（部分遮挡）、`full`（完全遮挡）；缩小分析域时还有 `outside_domain`，表示规则在指定域中没有匹配数据包。

预算耗尽时，`verdict="unknown"`、`complete=false`、`reason="analysis_budget_exhausted"`，丢弃部分区域和遮挡信息。此时空数组不能解释为没有差异。

## 构建与接口

CLI 使用当前官方标准库的实验性 async/fs 文件接口，编译目标为 native；没有第三方模块依赖。参考 [官方 CLI 结构说明](https://docs.moonbitlang.com/en/latest/tutorial/cli-quickstart.html)，把文件读写保留在入口包，策略解析、命令参数校验和分析逻辑在库中。

```powershell
.\scripts\moon.ps1 build --target native cmd/policy
.\scripts\moon.ps1 run --target native cmd/policy -- validate examples/before.json
```

`--` 用于分隔 moon 自身选项与应用参数。当前 Windows 可执行文件为 `_build/native/debug/build/cmd/policy/policy.exe`，构建产物不提交仓库。

可复用库新增 `parse_policy`、`parse_command`、`report_text`、`report_json`。报告函数应传入生成分析结果时使用的两份策略，以关联规则 ID。

核心测试继续默认运行 wasm-gc；CLI 单独使用 native。可运行 `scripts/moon.ps1 test --target native` 覆盖 native 下的同一组核心测试；文件与退出码集成检查为 `python scripts/check_cli.py`，需要本机 Python，并先完成 native 构建。
