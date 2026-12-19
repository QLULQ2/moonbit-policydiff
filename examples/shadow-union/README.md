# 两条前置规则联合遮挡

本例解释单份策略中一条规则为何无法执行，不比较两份策略。输入为 [policy.json](policy.json)，全部规则只匹配目标 `192.168.1.20:1883/TCP`，来源端口不限。

| 顺序 | ID | 来源 | 动作 |
| --- | --- | --- | --- |
| 1 | lower | 192.168.1.0/25 | allow |
| 2 | hidden-lower | 192.168.1.0/25 | deny |
| 3 | upper | 192.168.1.128/25 | deny |
| 4 | target | 192.168.1.0/24 | allow |

在仓库根目录运行：

```shell
moon run --target native cmd/policy -- shadow examples/shadow-union/policy.json target
moon run --target native cmd/policy -- shadow examples/shadow-union/policy.json target --json
```

预期：`complete=true`、`status="full"`、退出码 0。实际截走流量的前置规则按顺序为 lower 和 upper，各有一个完整区域：

| 前置规则 | 来源闭区间 | 目标 | 来源端口 | 目标端口 | 协议 | 代表包来源 |
| --- | --- | --- | --- | --- | --- | --- |
| lower | 192.168.1.0～192.168.1.127 | 192.168.1.20 | 0～65535 | 1883 | tcp | 192.168.1.0 |
| upper | 192.168.1.128～192.168.1.255 | 192.168.1.20 | 0～65535 | 1883 | tcp | 192.168.1.128 |

两个代表包的来源端口均为 0，其余字段与表中一致。`reachable=[]`、`reachable_witness=null`，因为整个 target 的匹配范围已经被前面覆盖。

hidden-lower 虽然与 target 有交集，但它自己的流量已经全部被 lower 截走，因此不会出现在 target 的实际遮挡来源中。lower 与 target 都是 allow，也仍然构成遮挡：遮挡判断的是规则能否成为首条匹配，与动作是否相同是两个问题。

这份结果没有计算“最少需要删除哪些规则”，也不建议自动删规则。删除 lower 会让 hidden-lower 开始匹配，原来允许的下半网段会变成拒绝。需要验证改动后的行为时，应另存修改后的策略，再用 compare 比较。

该案例纳入 `python scripts/check_shadow.py`；验证范围和报告格式见 [遮挡解释说明](../../docs/shadow-explanation.md)。
