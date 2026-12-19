# 相关工作与参考来源

本页区分问题背景、实现依赖与项目文档组织参考。相关系统用于说明已有工作，不表示 PolicyDiff 已复现其算法、覆盖其语义或与其完成了结果及性能对照。

## 网络策略分析背景

- [Batfish：Access-lists and firewall rules](https://batfish.readthedocs.io/en/latest/notebooks/filters.html)：访问规则行为、不可达规则与匹配查询等功能，说明策略行为分析已有成熟工具。
- [APKeep: Realtime Verification for Real Networks，NSDI 2020](https://www.usenix.org/conference/nsdi20/presentation/zhang-peng)：涉及多字段规则与增量网络验证。本项目当前完整重算两份单组策略，未实现 APKeep 的网络模型或增量算法。
- [Differential Network Analysis，NSDI 2022](https://www.usenix.org/conference/nsdi22/presentation/zhang-peng)：研究网络变化导致的端到端行为差异。本项目只比较显式访问策略，不模拟控制平面或复杂网络拓扑。

PolicyDiff 当前采用四维闭区间盒子、精确集合运算与包围范围树，另以逐包解释器和小域穷举复核。规则遮挡、行为差异及反例生成不作为新发明主张；实现细节与证据见 [算法说明](algorithm.md)、[验证记录](validation.md) 和 [优化报告](optimization.md)。

## MoonBit 生态内的相关项目

[geniuszby/moon-policy-diff](https://github.com/geniuszby/moon-policy-diff) 是应用授权和发布审查方向的相关项目，包含请求域、属性组合、租户约束及回归功能。已核对提交固定的公开源码，未执行该项目或验证其发布包；它不作为本项目依赖。双方共同点、语义与覆盖方式的区别，以及各自限制见 [定位比较](related-work.md)。

## 工具链与依赖

- [MoonBit 工具链与标准库](https://www.moonbitlang.com/download)：核心计算使用标准库数据结构、JSON 与 BigInt；文件 CLI 使用标准库实验性 async/fs 接口，实验计时使用标准库单调时钟。项目未引入第三方 MoonBit 模块。
- [MoonBit Native CLI Quickstart](https://docs.moonbitlang.com/en/latest/tutorial/cli-quickstart.html)：参考将命令参数与业务逻辑保留在库中、文件读写放在入口包中的组织方式。具体 API 以验证记录所列工具链为准。

仓库不附带工具链或标准库源码，使用依赖时适用相应上游许可。

## 公开配置示例

[AWS 自定义网络 ACL 文档](https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html) 的入站规则表用于建立 `examples/aws-nacl/` 的 IPv4/TCP 映射案例。规则顺序与无状态行为核对 [Network ACL basics](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)。只采用列明的规则参数，自行编写变更与解释，未运行 AWS 环境。逐字段对应和范围见 [案例说明](../examples/aws-nacl/README.md)。

项目自有代码和文档使用 Apache-2.0，外部资料及依赖仍适用各自授权，见 [THIRD_PARTY.md](../THIRD_PARTY.md)。

## 文档组织参考

[CGYH/moonospf](https://github.com/CGYH/moonospf) 的 README 用于参考项目说明的组织：清晰的输入输出、可运行示例、验证方法与能力边界。PolicyDiff 的分析对象与其 OSPF 离线工具不同，未将该仓库列为实现依赖。
