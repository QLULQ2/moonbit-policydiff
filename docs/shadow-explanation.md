# 规则遮挡解释

compare 已能报告每条规则是否遮挡。shadow 进一步回答：指定规则匹配的流量，实际上被哪些前置规则先命中？每条前置规则截走了哪些区域？还有哪些数据包能到达指定规则？

这是单份策略、指定规则、指定分析域内的计算，不发送数据包，也不修改配置。

## 命令与例子

```shell
moon run --target native cmd/policy -- shadow examples/after.json new-allow
moon run --target native cmd/policy -- shadow examples/shadow-union/policy.json target --json
moon run --target native cmd/policy -- shadow examples/after.json new-allow --domain examples/domain.json --json
```

位置参数为策略文件和规则 ID；支持 `--json`、`--domain`、`--max-operations`、`--max-boxes`。默认预算为 1,000,000 次运算与单集合 100,000 个盒子，均接受非负整数。规则 ID 不存在、文件或参数错误返回 2；解释完成返回 0（包括完全遮挡），预算不足返回 3。

完整过程见 [两条前置规则联合遮挡案例](../examples/shadow-union/README.md)。两个 /25 合起来覆盖一个 /24，不需要某一条前置规则单独覆盖目标。与目标有交集、但已被更早规则截走的规则，不会被误列为实际遮挡来源。

## 计算语义

设目标规则在分析域内的匹配集合为 M，初始剩余集合 R=M。按顺序扫描目标之前的规则：

1. 将当前前置规则的匹配范围与 R 求交，交集就是它实际截走的流量。
2. 非空交集记录为一个 blocker，保存规则 ID、从 1 开始的位置、动作、全部交集区域和一个代表包。
3. 从 R 中减去交集，继续处理后续前置规则。

最终 R 是能让目标规则成为首条匹配的流量。完成时，各 blocker 区域与 R 两两不交，并且并集恰好等于 M；不会把目标范围之外或域外的流量算入解释。

| status | 含义 |
| --- | --- |
| unshadowed | M 非空，所有匹配包均能到达目标 |
| partial | 一部分流量先匹配前置规则，另一部分仍到达目标 |
| full | M 非空，全部流量先匹配前置规则 |
| outside_domain | M 为空，不能据此断言规则在完整域中无效 |

动作相同也会产生遮挡。此处计算的是**实际首条匹配的流量归属**，不是最小覆盖集、最少删除集或配置修改建议。移除某条前置规则后，原先不可达的其他规则可能开始生效；应通过 compare 单独验证修改行为。

## 库接口与报告

`explain_rule(policy, rule_id, domain~, max_operations~, max_boxes~)` 返回 `ShadowExplanation`，非法策略、分析域、预算或规则 ID 抛出 `InputError`。默认 domain 为全 IPv4、TCP/UDP 和端口 0～65535，范围模型与 analyze 相同。

`shadow_report_json`、`shadow_report_text` 只接收解释结果，无需重新传入策略。公开类型见 [pkg.generated.mbti](../pkg.generated.mbti)。JSON 使用独立的 `shadow_report_version=1`，不修改 compare 的 `report_version=1`：

| 字段 | 含义 |
| --- | --- |
| complete、reason | 是否完成；完成时 reason=null，不足时 analysis_budget_exhausted |
| domain | 本次 bounds 与协议范围，缩小域的结论仅对该域有效 |
| rule_id、position | 被解释规则的 ID 和从 1 开始的位置 |
| status | 上表中的状态；未知时 null |
| blockers | 按原顺序列出的实际遮挡来源，每项含规则标识、action、regions、witness |
| reachable | 仍能到达目标规则的全部区域 |
| reachable_witness | 从 reachable 选取的代表包；无可达区域或未知时 null |
| stats | operations 和 peak_collection_boxes |

regions 沿用 compare 的协议与四维闭区间表示；witness 是 src、dst、protocol、sport、dport 五字段包。区域分片和代表包不保证最简形式。

预算耗尽时丢弃部分 blocker 和 reachable，返回 `complete=false`、`status=null`、空数组；不能把空数组理解为没有遮挡。运算预算不涵盖文件读取、全部校验及报告序列化成本；max-boxes 约束单集合，含累计遮挡片段集合，不是进程总内存硬上限。解释与 compare 使用独立入口和预算，默认 compare 不额外计算这些详情。

## 验证与性能限制

6 项新增 MoonBit 测试覆盖联合覆盖、真实流量归属、部分/全遮挡、域外、协议和端口边界、动作相同、非法参数及预算中断。其中用 64 份确定性策略，对每条规则在完整的 512 包小域上穷举，核对每个区域与独立逐包执行语义，并与原有遮挡状态对照。

`python scripts/check_shadow.py` 检查文件命令、退出码、公开联合覆盖案例与中文路径，使用独立 Python 解释器复核代表包，并检查选定的 256 主机 × 2 协议切片上的区域归属。证据写到 `_build/shadow-evidence.json`；小域与选定切片都是实现验证，不是任意输入的形式化证明。

```shell
moon build --release --target native cmd/policy
python scripts/benchmark_shadow.py
```

[规模实验](../benchmarks/results/20261219T162828Z-shadow/report.md) 包含 14 组配置、每组 3 次独立进程。第一条前置规则覆盖全部时可提前结束；间隔来源和四维交叉范围会增加碎片。默认预算下，1024 条间隔来源规则达到运算上限，64 条四维交叉规则达到盒子上限，均返回未知。计时包括启动、文件读取、校验、解释及 JSON 序列化，不能与旧的纯 analyze 计时直接比较；未测此功能的内存峰值，不提供生产规模保证。

原有 49 组比较配置另做了一轮回归：结论、运算、最大单集合盒子数与双向区域数量均与先前优化基线一致，34 组完成、15 组未知。[本轮记录](../benchmarks/results/20261219T163042Z/report.md) 仅重复一次，用于确定性结果对照，不作为新的性能提升证据。
