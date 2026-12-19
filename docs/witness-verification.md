# 独立复核反例

`scripts/verify_witness.py` 是仅依赖 Python 标准库的逐包解释器。它读取两份策略与分析报告，自己按规则顺序求值，不加载 MoonBit 库、不调用 CLI、不使用区间差、索引或集合大小算法。

## 用法

先用比较命令输出 JSON 报告，再交给检查器：

```shell
moon run --target native cmd/policy -- compare examples/sample-gap/before.json examples/sample-gap/after.json --json > report.json
python scripts/verify_witness.py examples/sample-gap/before.json examples/sample-gap/after.json report.json
```

文件应为 UTF-8，以上重定向适用于输出 UTF-8 的 shell。Windows PowerShell 5 的 `>` 默认可能写为 UTF-16，请显式保存为 UTF-8，或使用 PowerShell 7。比较发现差异时返回 1，不表示报告生成失败。

也可以直接运行 `python scripts/check_verifier.py`，它会生成实际报告并检验篡改情形；该检查需要先构建 native CLI，而独立的 verify_witness.py 本身不需要 MoonBit。

## 能核对什么

- 策略、报告版本、字段与具体五元组合法，未知或重复字段等错误明确拒绝。
- 每个非空差异方向存在一个反例，动作变化符合新增阻断或新增放行。
- 两边动作、命中规则 ID、从 1 开始的位置，或默认动作的 null 字段与给定策略一致。
- 反例属于报告声明的分析域及相应方向的某个差异区域。

成功输出的 JSON 包含 `scope="counterexamples_only"`、`verified_witnesses`，以及始终为 false 的 `global_equivalence_verified`、`difference_regions_verified`。它不要求反例是实际主机地址或服务端口，遵循本项目的数值包头模型。

## 不能证明什么

一个真实反例可以证明至少存在一处行为差异。这个检查器不验证所有区域的每个数据包、不检查区域覆盖完整性、不证明等价、不检查全部遮挡结论，也不判断真实网络连通性。

即使报告附有 `complete=true`，本检查器也不会因此认证该字段的正确性。它只基于输入的这两份策略核对反例，没有签名或版本身份认证；要确认策略来自哪个提交，仍应对照仓库和 CI 证据。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| 0 | 至少一个反例，报告内提供的所有反例均复核通过 |
| 1 | 反例与策略动作、方向、命中规则或声明范围不一致 |
| 2 | 输入文件、JSON、模式或报告状态非法，或当前非空方向没有反例 |
| 3 | 没有可复核反例；例如等价或未知报告，不代表复核了等价性 |

`check_verifier.py` 在仓库外复制该脚本，只提供输入文件来运行；15 个检查包含正常双向变更、默认动作、篡改数据包/动作/规则/范围、旧策略版本、重复键，以及等价和预算耗尽报告。它证明这些实现路径被检查，不构成一般正确性的形式化证明。
