# 与应用权限策略差异工具的定位比较

核对日期：2026-12-19。本页为公开文档和源码审阅，不是运行对照或性能排名。

## 核对版本

审阅对象为 [geniuszby/moon-policy-diff](https://github.com/geniuszby/moon-policy-diff)，固定到提交 [`c1051e0`](https://github.com/geniuszby/moon-policy-diff/tree/c1051e022532be439d4e3e6091c72465de9fa16a)。该提交的 moon.mod 声明版本 0.2.0；没有独立运行其程序或验证 Mooncakes 发布包。后续上游变化不自动包含在本页结论中。

## 共同点与区别

两个项目都比较策略修改前后的行为，提供具体变更见证和规则解释，也都限定各自的检查范围。仅凭“策略 diff、反例生成、规则解释”这些功能名称，不能构成独创性依据。

| 项目 | MoonPolicyDiff（上述提交） | 本项目 PolicyDiff |
| --- | --- | --- |
| 分析对象 | 应用主体、角色、动作、资源、属性与租户关系 | 来源/目标 IPv4、TCP/UDP、来源/目标端口 |
| 输入域 | 旧流程的显式请求集合；0.2 流程的种子请求与显式有限属性值组合 | 明确的数据包头分析域；CLI 默认完整 IPv4/TCP/UDP/端口域 |
| 计算路径 | 请求逐项求值；0.2 扩展复用 MoonPolicy 并增加发布审查 | 区间盒子表示集合，精确交集/减法与索引剪枝；不逐包枚举完整输入域 |
| 冲突语义 | 旧模型为拒绝优先；0.2 扩展保留上游 MoonPolicy 语义 | 有序规则首条命中，默认动作显式指定 |
| 结果 | 请求授权变化、轨迹、租户不变量、分动作变更预算和回归用例等 | 双向差异区域、五元组反例、命中规则和遮挡状态 |
| 完整性 | 只针对输入请求与声明的有限属性域，不覆盖未声明身份/资源/属性值 | 只针对支持语义与指定域；计算完整时返回等价或差异，预算耗尽返回未知 |

双方能力并不互相包含。本项目没有角色继承、属性授权、租户隔离或应用发布门禁；对方不是网络五元组 ACL 引擎，不能直接用本项目的规则和包头来检验其正确性。

## 源码依据

- [compare.mbt](https://github.com/geniuszby/moon-policy-diff/blob/c1051e022532be439d4e3e6091c72465de9fa16a/compare.mbt)：旧流程遍历 universe.requests，报告完整性限定于所提供请求域。
- [release_samples.mbt](https://github.com/geniuszby/moon-policy-diff/blob/c1051e022532be439d4e3e6091c72465de9fa16a/release_samples.mbt)：对每个种子生成声明属性值的乘积，去重；超限或无效域不输出部分样本。这是声明有限域内的穷举，不应误写为随机抽样。
- [evaluation.mbt](https://github.com/geniuszby/moon-policy-diff/blob/c1051e022532be439d4e3e6091c72465de9fa16a/evaluation.mbt)：旧模型收集匹配的 permit/deny，再按 deny 优先决定结果；与首条命中语义不同。
- [release_audit.mbt](https://github.com/geniuszby/moon-policy-diff/blob/c1051e022532be439d4e3e6091c72465de9fa16a/release_audit.mbt) 与 [moon.mod](https://github.com/geniuszby/moon-policy-diff/blob/c1051e022532be439d4e3e6091c72465de9fa16a/moon.mod)：0.2 路径依赖 eisem/moon_policy@0.1.0，使用其 access_changes 和 authorize，再检查发布约束。不能把旧模型的拒绝优先描述直接套到未经独立审查的上游引擎。
- 本项目的 [model.mbt](../model.mbt)、[analysis.mbt](../analysis.mbt) 与 [sets.mbt](../sets.mbt)：五字段模型、顺序解释器、允许集合编译和精确集合差；说明见 [算法文档](algorithm.md)。

没有复制对方源码或把它引入依赖；本次仅在已完成的网络 ACL 实现基础上审阅其定位。源代码审阅不能代替执行验证，也不能证明本项目算法在网络验证领域首次出现。

## 一个可运行的范围演示

[sample-gap 案例](../examples/sample-gap/README.md) 在放行 `/24` 之前插入拒绝 `.173`，人工请求只列 `.10`、`.200`。两个样本行为不变，完整集合分析却发现 `.173` 的新增阻断并生成反例。

这是同一网络模型下“列出的两个请求”与“完整规则集合”的范围对照，不是把 MoonPolicyDiff 当作测试对象。若有限域也声明了对应请求，该工具同样可能发现变更。

## 项目定位

PolicyDiff 聚焦限定网络 ACL 模型的 MoonBit 实现、完整差异区域计算和可复核证据。现有网络验证研究仍然是重要背景；此定位不能换算为论文创新、普遍性能优势或比赛通过保证。相关研究与来源见 [references.md](references.md)。
