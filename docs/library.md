# 将 PolicyDiff 用作库

核心库提供策略解析、逐包解释、精确差异分析和报告接口。它不依赖文件 IO 或 native 的 async/fs，已有 wasm、wasm-gc、JavaScript 与 native 测试；文件 CLI 的 native 限制不适用于核心库。

## 两个可运行示例

在项目根目录运行：

```shell
moon run --target native examples/library
moon run --target native examples/packet-trace
```

也可以将目标换成 wasm、wasm-gc 或 js。js 需要 Node。这两个示例都使用固定输入，不读文件、不修改网络规则、不发送探测流量。

| 示例 | 调用接口 | 可核对的输出 |
| --- | --- | --- |
| [library](../examples/library/main.mbt) | address、analyze、report_json | 半个来源网段新增阻断，后面的放行规则部分遮挡，并有命中规则反例 |
| [packet-trace](../examples/packet-trace/main.mbt) | parse_policy、ipv4、interpret | TCP 1883 命中 allow-mqtt；1884 使用默认 deny，rule_id 和 position 为 null |

示例中使用 `try!` 是因为输入固定；应用处理外部输入时，应捕获 `InputError`，把格式错误和分析结果分开处理。

## 在独立 MoonBit 项目使用

模块尚未发布到 Mooncakes，不应把 `moon add QLULQ2/policydiff` 当作已可用的安装方式。当前可以用 MoonBit 工作区把源码模块和调用项目放在一起：

```text
workspace/
  moon.work
  policydiff/       # 本仓库源码或 moon package 解包目录
    moon.mod
    ...
  app/
    moon.mod
    cmd/
      main/
        moon.pkg
        main.mbt
```

`workspace/moon.work`：

```text
members = ["policydiff", "app"]
```

`app/moon.mod`：

```text
name = "local/policy_app"
version = "0.0.0"
import {
  "QLULQ2/policydiff@0.0.1",
}
```

`app/cmd/main/moon.pkg`：

```text
import {
  "QLULQ2/policydiff" @policy,
}
pkgtype(kind: "executable")
```

将 library 示例的 main.mbt 复制到 app/cmd/main/main.mbt，在 app 目录运行 `moon run --target native cmd/main`。工作区会把依赖解析到本地模块；这里的版本声明不表示该版本已经在注册表发布。工作区写法参考 [MoonBit 模块依赖说明](https://docs.moonbitlang.com/en/latest/toolchain/moon/module.html#dependency-management)。

## 如何处理分析结果

`analyze` 返回 Analysis，至少应检查以下字段：

- `domain`：本次分析的范围。默认完整 IPv4/TCP/UDP/端口域；传入缩小域时，等价与遮挡结论仅对该域有效。
- `complete` 和 `verdict`：当前实现只在 complete=true 时返回 Equivalent 或 Different；预算不足时为 Unknown、complete=false，不能把空数组当作等价。
- `blocked`、`opened`：完整分析后得到的两个方向的区域；区域包含闭区间端点。分片数量、顺序和代表数据包不应被当作最简表示保证。
- `blocked_witness`、`opened_witness`：非空差异方向的具体数据包及两边动作、规则 ID、从 1 开始的位置；默认动作的规则字段为空。

`report_json` 和 `report_text` 应传入产生分析结果时使用的同一对策略。`observer` 是可选诊断回调，供阶段测量使用，不应依赖它改变输入或控制策略执行。完整类型和函数见 [公开接口](../pkg.generated.mbti)。

## 解释指定规则的遮挡来源

`explain_rule(policy, rule_id, domain~, max_operations~, max_boxes~)` 单独计算目标规则的实际遮挡来源。先检查返回值的 complete：完成后 blockers 给出实际首条命中的前置规则、区域与代表包，reachable 给出仍能到达目标规则的区域；预算耗尽时 status=None，部分结果丢弃。

`shadow_report_json(result)` 和 `shadow_report_text(result)` 输出独立报告，不改动原有 analyze 和 compare 报告。它们解释流量归属，不计算最小覆盖集或安全删除方案。参数、状态、报告格式和案例见 [遮挡解释说明](shadow-explanation.md)。

## 打包与隔离调用验证

在项目根目录运行：

```shell
moon package
python scripts/check_package.py --target all
```

检查器会重新调用 `moon package`，检查实际源码 ZIP：包含实现、公开接口、示例和许可证，排除工具链、缓存与编译产物，并逐文件核对内容。随后在仓库之外的临时目录解包、创建独立调用模块，复制打包文件中的两个示例，在指定目标下检查、编译和运行，核对输出的差异区域与命中规则。

`--target all` 在四个目标分别运行两个示例，共 8 次。默认只验证 native。它只使用本地工作区依赖，不将当前源码目录作为依赖链接，也不调用 moon publish。工具链和标准库仍使用本机安装版本，检查不等于证明完全离线可安装或跨版本兼容。

证据保存到 `_build/package-evidence.json`，包含包文件哈希、逐文件清单、工具链版本、目标和实际输出；这个证据由 CI 作为产物保留。源码包通常位于 `_build/publish/QLULQ2-policydiff-0.0.1.zip`，它不是预编译程序，也不等于已经发布到 GitHub Releases 或 Mooncakes。
