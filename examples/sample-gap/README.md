# 两个请求样本遗漏、集合分析发现的单地址变更

本例比较同一个网络 ACL 模型下的两种检查范围：只执行两个已列出的数据包，或者分析完整规则集合。它不是对其他策略引擎的兼容性或性能测试。

## 输入

- [before.json](before.json)：允许来源 `192.168.1.0/24` 访问服务器 `192.168.1.20:1883/TCP`，来源端口不限；默认 deny。
- [after.json](after.json)：先拒绝来源 `192.168.1.173` 的同类访问，再放行原 `/24`；默认 deny。
- [samples.json](samples.json)：只包含来源 `.10` 和 `.200`、来源端口 50000 的两个访问，没有 `.173`。

## 有限请求检查

对 samples.json 的两个数据包分别执行新旧策略，结果均为 allow → allow，因此“这两个样本没有行为变化”成立。这个结论不表示其他来源、端口或协议也无变化，更不能据此判定两份策略等价。

## 集合分析

在项目根目录运行：

```shell
moon run --target native cmd/policy -- compare examples/sample-gap/before.json examples/sample-gap/after.json --json
```

预期退出码为 1，报告 different、complete=true：

- 新增阻断恰好是来源 `.173`、目标 `192.168.1.20`、TCP、目标端口 1883、任意来源端口。
- 没有新增放行；new-allow 部分遮挡。
- 生成的反例来源为 `.173`，旧策略命中 old-allow，新策略命中 deny-single-host。
- `.172` 和 `.174` 保持允许；目标端口 1884 或 UDP 1883 仍为默认拒绝。

分析命令没有 samples.json 参数，不会从这两个样本中选取反例；它直接计算两份策略允许集合的差异。只要计算完整，检查范围就包括未被人工列出的 `.173`。

## 自动复核

```shell
moon build --target native cmd/policy
python scripts/check_scenarios.py
```

验收脚本先核对人工填写的完整差异区域，再使用独立的逐包解释器确认两个有限样本没有变化、生成反例在样本之外，以及七个选定数据包符合预期。证据在 `_build/scenario-evidence.json` 的 sample-gap-single-host 条目，包括 sample_baseline 和完整集合报告。

本例只说明有限请求检查的覆盖边界。如果某个请求工具把 `.173` 纳入其声明域，也能观察到这处变化。这里没有调用 MoonPolicyDiff，不用该例声称其他工具漏报或本项目在整个网络验证领域具有首创性。
