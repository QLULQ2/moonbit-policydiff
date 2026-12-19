# AWS 官方网络 ACL 示例的策略映射

## 来源与性质

来源为 AWS 官方文档 [Custom network ACLs for your VPC](https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html) 的 Example inbound rules 表，核对日期为 2026-12-19。规则顺序与无状态语义依据 [Network ACL basics](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)。

这是根据真实产品配置格式的官方示例手工建立的离线案例，不是生产配置、客户数据或 AWS 导出文件。`before.json` 映射官方参数；`after.json` 的第 90 号拒绝规则是本项目人为设计的变更，不是 AWS 文档中的建议。

## 逐规则映射

| 官方入站规则号 | 来源 IPv4 | 目标 TCP 端口 | 模型规则 ID | 动作 |
| --- | --- | --- | --- | --- |
| 100 | 0.0.0.0/0 | 80 | aws-in-100 | allow |
| 110 | 0.0.0.0/0 | 443 | aws-in-110 | allow |
| 120 | 192.0.2.0/24 | 22 | aws-in-120 | allow |
| 140 | 0.0.0.0/0 | 32768～65535 | aws-in-140 | allow |
| 星号默认规则 | 任意 IPv4 | 未被允许的流量 | policy.default | deny |

官方按规则号由小到大，首次匹配即停止。PolicyDiff 按数组顺序执行，因此保留上述排序；修改后把 change-in-90 放到数组首位。

本映射将未限制的来源端口填为 `[0,65535]`，目标地址填为 `0.0.0.0/0`。此处假设数据包已经选定由该入站 ACL 检查；目标地址不限不表示 AWS 对全互联网目标都应用这份 ACL。AWS 子网关联及数据包是否真正经过该 ACL 不由本案例判断。

## 改动与预期

新增规则 change-in-90：拒绝来源 `192.0.2.0/24`、TCP、目标端口 22，其余字段不限。它先于原规则 120 生效。

```shell
moon run --target native cmd/policy -- compare examples/aws-nacl/before.json examples/aws-nacl/after.json --json
```

预期为 different、complete=true：新增阻断只有来源 `192.0.2.0/24` 的 TCP 22 访问，来源端口和模型目标地址不限；没有新增放行。原 aws-in-120 完全遮挡。

示例数据包：`192.0.2.10:50000 → 10.0.1.20:22/TCP`，修改前允许并命中 aws-in-120（第 3 条），修改后拒绝并命中 change-in-90（第 1 条）。来源在该网段外的 SSH 仍默认拒绝；TCP 443 和官方列出的临时端口范围保持原行为。

## 映射边界

- 仅将入站规则投影到 IPv4、TCP/UDP 模型。官方 IPv6 规则、ICMP 等其他协议不在比较域内，未悄悄当成已支持。
- 不包括文档中的出站规则，不验证双向连接。临时端口规则只作为数值条件匹配，不推断某个数据包属于已建立连接。
- 不包含安全组、路由、子网关联、NAT、服务状态或真实链路。允许的结论只属于该单组策略模型。
- 当前没有 AWS 格式导入器；人工映射和来源用于让读者复核对应关系，不承诺可以直接读取 AWS API 响应。
- 未创建云资源或运行网络探测，也未与 AWS 实际执行结果对照。

配置参数按上述来源记录，说明文字和场景验收由本项目编写；未转载官方文档整页或图片。来源授权说明见 [THIRD_PARTY.md](../../THIRD_PARTY.md)。
