# 依赖、资料与来源

PolicyDiff 自有代码和文档采用 [Apache-2.0](LICENSE)。依赖、引用的外部资料及其商标仍适用各自的授权；本项目许可证不改变外部资料的许可。

## 实现依赖

核心和文件 CLI 仅导入 MoonBit 标准库，无第三方 MoonBit 模块。标准库来源为 [moonbitlang/core](https://github.com/moonbitlang/core)，本次验证版本为 `1.0.0-rc2+ca74ebe6d`；其主许可证为 Apache-2.0，上游子组件的声明以标准库随附的许可证文件为准。

仓库不分发 MoonBit 工具链、标准库源码或编译后的可执行程序；自动检查会在运行环境安装工具链并构建。本页不是二进制分发的完整运行时许可清单，发布二进制时还需核对编译器、运行时和目标平台依赖的随附声明。

## 配置示例

`examples/aws-nacl/` 根据 AWS 官方网络 ACL 文档中的入站 IPv4/TCP 规则参数手工建立，附有来源和逐字段映射说明。保留配置事实所需的规则编号、端口和地址，自行撰写解释与测试；未复制 AWS 文档整页、插图或原始生产配置。

该示例只是官方配置示例在限定模型中的映射，不表示来自实际 AWS 账号、经 AWS 部署验证或获得 AWS 背书。来源与范围见 [示例说明](examples/aws-nacl/README.md)。

## 相关工作与文档参考

Batfish、APKeep、Differential Network Analysis 用作问题背景；MoonBit CLI 文档与 moonospf README 用作接口组织和说明结构参考。它们未被引入为本项目运行依赖，也未将其代码或论文内容作为本项目源码重新授权。对应链接与关系见 [参考来源](docs/references.md)。

geniuszby/moon-policy-diff 的公开文档和代码用于生态内相关工作审阅；未复制源码或引入依赖。对照固定提交、范围和局限见 [定位比较](docs/related-work.md)。

## 开发工具

Codex 用于辅助实现、测试与文档整理，具体说明见 [开发说明](docs/development.md)。GitHub Actions 中引用的 checkout、setup-python 操作通过固定提交运行，其自身的许可见对应上游仓库；源码仓库不附带这些操作的代码。
