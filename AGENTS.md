# Osistack

工作开始及交付前须阅读 [PerishLab delivery governance](https://github.com/PerishLab/.github/blob/main/GOVERNANCE.md)；该文件是组织级 Issue、PR 与验收政策的权威，本文件只规定仓库约束。

## Question

如何以可观察、可替换的 OSI 分层网络栈，在不夸大证据的前提下逐步实现自建协议能力？

## Responsibility

本仓库实现 HTTP/1.1、HTTP/2、HTTP/3，以及自建 TLS 与 QUIC；产品范围、已批准决策、排除项、里程碑和验证阶梯仅由 [PerishLab/osistack#3](https://github.com/PerishLab/osistack/issues/3) 约束。改变契约须在 Issue 记录理由。

## Invariants

- 依赖由组合 crate 指向协议 crate；协议核心均为 sans-I/O，阻塞 I/O 只经 `radicula-socket` adapter，由 `osistack` 接线。最多 10 个 crate，各负单一职责；禁止 `utils`、`shared`。`wire` 仅放多个协议共用的二进制原语，不作工具箱。
- `osistack`（`crates/lib`）是唯一组合点和 Plumb anchor。层间 seam 使用 trait 与数据：`quic` 定义握手 provider、由 `tls` 实现；`h3` 定义 transport、由 `quic` 实现。TLS 握手引擎与 record layer 分离，因为 QUIC 只使用握手（RFC 9001）。
- 第三方依赖必须有真实消费者，公共构建必须能取得依赖并满足其许可。借用来源仅限许可规则允许者；任何引入同一变更即登记于 `CREDITS.md`，按实际层级记录来源、版本、许可及所涉模块，复制或改编还须携带上游版权与许可文本。GPL 系来源仅可作外部工具，不复制其代码或向量。
- `osistack` 的 capability profile 是支持、排除及未验证状态的唯一声明，必须与代码一致；没有测试证明的能力不得宣称。Linux 测试与画像不代表 macOS/Windows 已支持。
- HTTPS 默认使用系统 CA；`--cacert FILE` 或调用方设置的 `Client.roots` 完全替换该根集合。空根集或无系统信任库须报错；没有 `-k`。`--http3` 可回退 TCP HTTPS，`--http3-only` 不回退，二者均要求 `https://`。
- workspace `publish = false` 在获接受的首个 `0.1.0` release Issue 前保持不变；`https://releases.osistack.perish.uk` 尚未上线。在对应 Issue 接受且发布准备条件满足前不得开启、盖章或发运 release。

## Non-goals

不得在本文件复制 Issue #3 的子集、排除项或里程碑，也不得把外部兼容性、未验证平台或未经测试的能力写成承诺。凭据承载消费者 hardrig、santi、ensign 在 Issue #3 决策 D7 条件满足前不得替换。

## Authorities

- [Issue #3](https://github.com/PerishLab/osistack/issues/3)：产品契约与验证阶梯。
- [README.md](README.md)：产品介绍、消费者入口及当前使用说明。
- [CREDITS.md](CREDITS.md)：借用规则、来源登记及运行时测试语料许可记录。

### Gaps

`https://releases.osistack.perish.uk` 尚未上线；其启用属于获接受的首个 `0.1.0` 发布工作。workspace 的 `publish = false` 须保持至该 release Issue 获接受。

## Verification

开发时运行聚焦测试，在完整交付边界运行适用的 Guard。叶节点由内联 RFC vectors 验证；模拟器存在后还须通过确定性 simulation。外部套件、Wycheproof、fuzzing 和公共端点 smoke test，只有在 Issue 明确提升且已建立稳定基线后才成为门禁；消费者 parity 在消费者仓库验证，不阻塞本仓库验收。逐级如实报告：未运行即标记未运行，通过低级门禁不代表高级门禁通过。测试语料只能从环境变量提供的路径读取，不得嵌入；先在 `CREDITS.md` 登记许可。

## Exit

交付前重读组织治理与 Issue #3，确认实现、profile、测试证据和声明一致；只完成该 Issue 授权范围，并在 Issue 记录契约变更及理由。
