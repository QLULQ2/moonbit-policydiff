# 场景与可复核结果

本目录提供四组构造场景和一组来自 AWS 官方网络 ACL 示例的手工映射。每组均有修改前后输入、运行命令、预期行为和解释；不依赖硬件或真实服务。

需要直接调用库时，另有 [library](library/main.mbt) 与 [packet-trace](packet-trace/main.mbt) 两个可运行程序，分别展示策略比较与逐包规则解释；独立项目配置和打包检查见 [库使用说明](../docs/library.md)。这两个程序不增加策略场景的验收计数。

在项目根目录安装好 MoonBit 后运行以下命令。比较不等价时退出码为 1，是正常的分析结果。Windows 也可用 `scripts/policy.ps1 compare ...`。

## 1. 防止规则顺序造成 MQTT 误阻断

输入：[before.json](before.json)、[after.json](after.json)。原策略允许 `192.168.1.0/24` 访问 `192.168.1.20:1883/TCP`；新策略先拒绝 `192.168.1.0/25`，再放行原网段。两份策略均默认拒绝。

```shell
moon run --target native cmd/policy -- compare examples/before.json examples/after.json
```

预期：新增阻断仅为来源 `192.168.1.0～127`、目标 `192.168.1.20`、TCP 1883、任意来源端口；没有新增放行。`192.168.1.10:50000` 的访问原先命中 old-allow，现在命中 new-deny。来源 `.200` 不受影响。后面的 new-allow 部分遮挡。

原因：首条匹配立即停止，后面的允许不能覆盖已经命中的拒绝。把新策略的两条规则交换顺序，会与旧策略等价，但拒绝规则完全遮挡。

## 2. 发现端口范围扩大导致的新增放行

输入：[before](port-open/before.json)、[after](port-open/after.json)。原策略只允许同一网段访问服务器 TCP 1883，新策略把允许范围扩大到 1883～1884。

```shell
moon run --target native cmd/policy -- compare examples/port-open/before.json examples/port-open/after.json
```

预期：只新增允许来源 `192.168.1.0/24` 访问 `192.168.1.20:1884/TCP`，来源端口不限；没有新增阻断。具体访问 `192.168.1.10:50000 → 192.168.1.20:1884/TCP` 从默认拒绝变成命中 mqtt-plus-one 放行。

原因：端口是闭区间，新增的上端点 1884 也会匹配；1883 保持允许，UDP 1884 仍然默认拒绝。

## 3. 检查网段规则重构是否保持行为

输入：[before](equivalent-split/before.json)、[after](equivalent-split/after.json)。把一个 `/24` 放行拆为 `192.168.1.0/25` 和 `192.168.1.128/25` 两条放行，其余条件和默认动作相同。

```shell
moon run --target native cmd/policy -- compare examples/equivalent-split/before.json examples/equivalent-split/after.json
```

预期：equivalent、complete=true，两个差异方向均为空，无反例。两个 `/25` 不重叠且合起来恰好覆盖原 `/24`，因此末段 0、127、128、255 的访问行为保持一致，网段外仍拒绝。规则文本、数量和 ID 不同不影响这个结论。

## 4. 官方网络 ACL 配置示例映射

输入：[AWS 示例修改前](aws-nacl/before.json)、[示例改动后](aws-nacl/after.json)。完整来源、逐字段映射和限制见 [AWS 案例说明](aws-nacl/README.md)。

```shell
moon run --target native cmd/policy -- compare examples/aws-nacl/before.json examples/aws-nacl/after.json
```

预期：在原先允许来源 `192.0.2.0/24` 的 SSH 规则前，插入同一来源的 TCP 22 拒绝规则后，该网段的 SSH 新增阻断；原 SSH 放行规则完全遮挡。HTTP、HTTPS 和临时端口放行规则保持原行为。

## 5. 未被人工请求列出的单地址变更

输入：[before](sample-gap/before.json)、[after](sample-gap/after.json)，人工样本为 [samples.json](sample-gap/samples.json)。修改前放行 `/24`，修改后在前面插入只拒绝 `.173` 的规则；样本只列 `.10` 与 `.200`。

```shell
moon run --target native cmd/policy -- compare examples/sample-gap/before.json examples/sample-gap/after.json --json
```

预期：两个样本都保持 allow → allow，但集合分析得到来源 `.173`、目标服务器 TCP 1883、来源端口不限的新增阻断，并生成未列入样本的反例。不能用两个样本无变化推导全域等价。详细过程及范围说明见 [sample-gap](sample-gap/README.md)。

## 6. 解释两条前置规则的联合遮挡

输入：[shadow-union/policy.json](shadow-union/policy.json)。两条实际生效的 /25 规则共同覆盖后面的 /24，另有一条已被更早规则遮挡的重复范围规则。

```shell
moon run --target native cmd/policy -- shadow examples/shadow-union/policy.json target --json
```

预期：目标完全遮挡，实际来源仅为第 1 条 lower 和第 3 条 upper，分别截走下半和上半网段；第 2 条 hidden-lower 不截走任何流量，不在来源列表中。每个来源都有区域和代表包，仍可到达目标的区域为空。完整解释与删除规则的风险示例见 [案例说明](shadow-union/README.md)。

这个案例由 `python scripts/check_shadow.py` 单独验收，不计入下面 5 组策略比较场景的数量。

## 自动验收

```shell
moon build --target native cmd/policy
python scripts/check_scenarios.py
python scripts/check_shadow.py
```

可审查的期望值保存在 [scenarios.json](scenarios.json)。检查器将实际 JSON 报告与预先填写的完整差异区域、结论和部分遮挡状态对照，再通过独立 Python 逐包解释器复核反例和 23 个选定数据包的行为。sample-gap 还额外核对两个有限样本无变化，反例不在样本中。具体证据写到 `_build/scenario-evidence.json`；该文件是本地生成产物，不提交仓库，CI 会保存为运行产物。

选定数据包检查不构成完整输入空间证明；完整差异来自 MoonBit 的精确集合运算，实现验证还包括测试中的小域穷举。
