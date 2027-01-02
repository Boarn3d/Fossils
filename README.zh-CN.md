# Fossils

[![CI](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml/badge.svg)](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![无需第三方 Python 依赖](https://img.shields.io/badge/Python%20runtime%20deps-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

[English](./README.md) | 简体中文

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/icon-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/icon-light.svg" />
    <img alt="Fossils" src="./docs/assets/icon-light.svg" width="180" />
  </picture>
</p>

<p align="center">
  <em>"Poetry is as useful as a machine."</em><br>
  <sub>— Frank O'Hara, 1950</sub>
</p>

<br>

**为你 Git 仓库中未公开的作品提供去中心化时间戳、加密同步与选择性披露。**

Fossils 是一款基于 Git 的命令行工具，为学生、作家、研究者、艺术家、工程师或任何形式的内容创作者打造。它能在不公开作品的情况下为其打上去中心化时间戳，还支持端到端加密同步，以及在任何时候选择性披露。你可以用 Fossils 协助证明你的作品在最晚某时就以某种形态存在。

Fossils 对已 Commit 的内容进行签名，再通过 [OpenTimestamps](https://opentimestamps.org/) 将这些信息锚定到比特币区块链上。跨设备同步时，Fossils 将作品打包成 Git bundle，再用 `age` 加密。需要对外分享时，你可以只公开证明，也可以从当初存证的快照中选择要披露的文件。

[试试看。](https://boarn3d.github.io/Fossils/try/) · [No. 11.668](https://boarn3d.github.io/Fossils/no-11.668/)

## 设计哲学

- **与传统 Git 工作流隔离。** 存证时，Fossils 直接从 Git 对象库读取数据，不改动工作区。你可以照常提交、创建分支、修改最近一次提交（`amend`）或变基（`rebase`）。
- **不需要注册账号或登录平台。** 请妥善保管密钥。Fossils 支持标准的 Git 远程仓库。你可以选用托管平台、自建服务器，甚至是另一块离线硬盘。
- **神龟虽寿，犹有竟时。** 但你留下的证明不会。Fossils 只绑定文件的路径和原始字节，与文件如何生成或保存无关。每次导出都附有一份独立的验证指南 `VERIFY.md`。有了原始文件、证明和比特币区块链数据，任何人都可以用 Python、`ssh-keygen` 和 `ots` 完成验证。

## 快速开始

假设你刚在 `paper/derivation.tex` 里写完一段推导，想在继续修改论文之前为这一版存证。以后，合作者可以单独核对这份推导是否在这个时间点已经存在，而你无需提供整本笔记。

### 安装与初始化

Fossils 支持 Linux、macOS（[注意事项](./docs/FAQ.md#is-macos-supported)）和 Windows 平台，需要先安装 Git 和 OpenSSH 8.1+（`ssh-keygen`）。加密同步功能需要额外安装 `age`。

**推荐方式（无需自己配置 Python）：**

```sh
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Boarn3d/Fossils/main/install/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/Boarn3d/Fossils/main/install/install.ps1 | iex
```

使用安装脚本前，有几点需要注意：

- **请先装好 Git 和 OpenSSH。** 无论在哪个终端里使用 Fossils，Git 和 OpenSSH（`ssh-keygen`）都必须能在 `PATH` 中找到（不要只装在某个临时环境里）。
- **不会改动你原有的 Python 环境。** 脚本会通过 [`uv`](https://docs.astral.sh/uv/) 为当前用户单独安装隔离的 Python 3.12 和 Fossils（不需要管理员权限或 `sudo`）。如果电脑上还没有 `uv`，脚本会先征得你同意再下载安装。
- **按提示重开终端。** 安装结束后，如果脚本提示打开新终端，请照做后再运行 `fossils`。以后升级只需运行 `uv tool upgrade fossils`。

如果你习惯自己管理 Python 环境，也可以直接安装：

```sh
uv tool install --python 3.12 --managed-python fossils
# 如果本机已有 Python 3.11+，也可以：
pipx install fossils
```

安装完成后，进入你的 Git 仓库初始化：

```sh
fossils init
```

`fossils init` 会为当前仓库配置对应的 Ed25519 签名密钥。如果默认密钥 `~/.ssh/fossils_ed25519` 不存在，Fossils 会新建一个。你可以在其他仓库中复用同一把密钥。

初始化时，你还可以按需配置加密同步或证明发布。设置保存在 `.git/fossils/config.toml` 中。以后要修改设置，随时可以重新运行 `fossils init`，或直接编辑这个设置文件。

### 1. 提交并存证

像平常一样提交改动 `git commit`，然后运行 `fossils stamp`。Fossils 会对 `HEAD` 指向的**完整快照**签名，将加盐后的哈希值发送给 OpenTimestamps，并在本地保存一份回执。

等待比特币网络确认通常需要数十分钟到两小时。你可以继续编辑和提交，后续改动不会影响已经发出的存证请求。

如果启用了加密同步，可以用 `fossils epush` 备份已提交的内容和已确认的证明。**待确认的回执只保存在发起存证的仓库中**，不会随之同步。

### 2. 获取并验证时间戳

回到发起存证的仓库，运行以下命令，获取时间戳并根据比特币区块链数据进行验证。

```sh
fossils stamp --update
```

即使命令正常退出，时间戳也可能仍在等待确认。请以输出的状态为准。

- 如果显示 **Pending（待确认）**，稍后再运行一次 `fossils stamp --update`。
- 如果显示 **Confirmed（已确认）**，说明 Fossils 已将证明和快照保存在 Git 中。下次运行 `fossils epush` 时，两者会一并同步。

可以用 `fossils status` 随时查看本地记录和待确认的请求。这条命令只查看存证状态，不会更新记录。

### 3. 选择性披露推导

将 `<commit-id>` 替换为当时的 commit ID。至少要写 8 位 commit ID (且能确定唯一提交)。这里也可以输入 Git 标签。

```sh
fossils export <commit-id> ../evidence --only paper/derivation.tex
fossils verify ../evidence/proof ../evidence/work
```

把整个 `evidence/` 目录发给合作者。对方就能核对这份推导在原始快照中的路径，并逐字节验证文件内容。

- 如果想**导出完整快照**，省略 `--only paper/derivation.tex` 即可。你将得到存证时整个仓库的文件快照。
- 如果想**只公开证明**，运行 `fossils publish <commit-id>` 即可发布签名和时间戳，无需公开作品。示例见[本仓库的 `proofs` 分支](https://github.com/Boarn3d/Fossils/tree/proofs)。

### 其他常用命令

| 命令 | 用途 |
| --- | --- |
| `fossils search <commit-id>` | 离线查找证明 |
| `fossils fsck` | 检查仓库完整性 |
| `fossils fsck --remote` | 测试能否从加密备份中恢复数据 |

## 工作原理

Fossils 根据文件路径和内容构建 Merkle 树，用 Ed25519 对根摘要（前缀为 `merkle-v1:`）签名。随后，将摘要与签名拼接并计算哈希，仅将加盐后的哈希值提交给 OpenTimestamps 申请时间戳。只要快照中所有文件的路径和内容相同，算出的 Merkle 根就相同。提交的元数据和祖先关系都不影响结果。

Fossils 在 `refs/fossils/records` 中维护一条独立于工作分支的存证历史。每当一份证明得到时间戳确认，Fossils 就会将它和对应的快照追加到这条历史中，并保留所有的旧记录。快照直接复用 Git 已有的 blob 对象，无需重复存储文件内容。即使日后通过 rebase 改写了工作分支的历史，你依然可以找回当初存证的快照。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-light.svg" />
  <img alt="Fossils 架构概览" src="./docs/assets/architecture-light.svg" />
</picture>

## 不著一字，尽得风流

**存证一旦完成，Fossils 便可退场。**

### 只绑定快照本身

Fossils 证明只绑定文件的相对路径和原始字节。只要保留了可靠的备份，在没有 `fossils export` 或 Git 历史的情况下，也能使用 `proof/` 完成全量验证与选择性披露。因此，请始终确认备份的保真性（详见 [常见问题](./docs/FAQ.md)）。

### 不依赖特殊实现

Fossils 存证生命周期的最后一步是为证明更新时间戳。此后的任何操作都不需要 Fossils 存在。独立验证只需随附的 `VERIFY.md` 与标准密码学工具（SHA-256、OpenSSH Ed25519、比特币 OpenTimestamps）。

加密备份同样仅凭 `git`、`age` 和你的密钥即可恢复（详见 [协议规范](./docs/PROTOCOL.md)）。

## 验证与同步的边界

- **时间戳能确定什么？** 验证通过后，可以确定这份签名快照最迟在相应的比特币区块产生时就已存在。区块头只给出一个近似时间，无法据此确定作品的精确创作时刻。
- **签名能证明谁是作者吗？** 通过签名，你只能确认签署这份快照用的是哪把密钥。要证明密钥属于谁、作品又出自谁手，还需要其他证据。
- **披露一个文件会透露多少信息？** Merkle 包含证明能证实这个文件属于当时的快照，也会透露快照中的文件总数。仅凭这份证明，无法判断对方是否披露了所有相关材料。
- **如何核验比特币区块？** 默认情况下，Fossils 会查询 4 个公共比特币 API。至少要有 3 个返回一致的结果。即使已有 3 个结果一致，只要第 4 个返回的结果与它们不同，验证也会失败。要使用自己的 Bitcoin Core 节点，请在 `[ots]` 下设置 `verify_mode = "bitcoin_rpc"`。
- **哪些内容会同步？** `epush` 和 `epull` 只同步配置中指定的工作分支和已确认的记录。未提交的改动、未跟踪的文件、待确认的回执和本地配置都留在原设备上。私钥需要另行备份。Fossils 不接受 Git LFS 指针文件。

## 文档（英文）

### 入门

- [用户指南](./docs/GUIDE.md) — 如何管理签名密钥、使用命令和配置仓库。
- [常见问题](./docs/FAQ.md) — 待确认的回执、换行符、Windows 路径及故障排查。
- [部署示例](./docs/SCENARIOS.md) — 如何配置加密同步和公开发布证明的分支。

### 进阶

- [安全说明](./docs/SECURITY.md) — 威胁模型、验证所依赖的假设，以及哪些元数据可能泄露。
- [协议规范](./docs/PROTOCOL.md) — 证明格式、存储布局，以及如何在没有 Fossils 的情况下手动恢复数据。
- [罕见问题排查](./docs/dev/EDGE_CASES.md) — SSH 选错密钥、Git 名称冲突，以及备份恢复后验证失败的原因。
- [同步行为对照表](./docs/dev/SYNC_MATRIX.md) — `epush` 和 `epull` 如何处理分支历史分歧、冲突和重试。
- [边缘情况与压测表](./docs/dev/HARDENING_MATRIX.md) — 事务崩溃恢复、敌意宿主环境、对抗性负载与规模压力基准。

### 开发者文档

- [搭建开发环境](#开发) — 安装开发依赖，运行检查和测试。
- [CLI 交互契约](./docs/dev/CLI_CONTRACT.md) — 面向脚本与插件的 `--json`（schema v1）、`--csv` 与退出码规范。
- [架构与重构](./docs/dev/REFACTOR.md) — 设计原则及实现中的取舍。
- [路线图](./docs/ROADMAP.md) — 开发工作的优先级和项目范围。

## 开发

```sh
pip install -e ".[dev]"
ruff check src tests
pytest
```

## 许可

Fossils 软件代码与技术文档（含 `site/try/`）采用 [MIT 许可证](./LICENSE)。

`docs/stories/` 以及 `site/` 下故事页面（如 `site/no-11.668/`）中的原创故事文字采用 [CC BY-NC-SA 4.0](./docs/stories/LICENSE) 协议授权；内嵌的第三方字体资源（如 Noto Serif SC）沿用其上游许可（SIL OFL 1.1）。

### 一点感想

欢迎大家学习、使用、修改和分享这个项目。你也可以从中汲取灵感，动手构建自己的实现。

我认为自由共享的知识、思想和技术能造福整个世界，这也是互联网共享精神伟大之处。

我开发Fossils的想法非常简单。如今AI快速发展，原创性溯源日渐重要。无论你是学生、作家、研究人员、独立开发者或是任何形式的内容创作者，都应该能以去中心化的方式证明你的成果最晚在什么时候已经出现，当时已有什么内容，进而佐证你的原创性。

我尊重商业活动，也尊重每个人从自己的劳动成果中获益的权利。我希望 Fossils 能得到同样的尊重。

我不鼓励把 Fossils 简单地重新打包、换个名字或部署到服务器上就拿去转卖。我也不支持刻意隐瞒作品的来历，把别人的成果说成自己原创的。

如果没有那么多人慷慨地分享他们的开源项目、技术规范和工具，也就没有今天的 Fossils。感谢每一位让这个项目成为可能的人。

我希望这种互联网共享精神能一直延续下去，也希望每个从中受益的人，终将成为使别人受益的人。

*以上仅代表我个人的看法，不附加任何法律限制。本项目采用 [MIT 许可证](./LICENSE)。*

### 关于 Anthropic

我强烈谴责 Anthropic 在发展人工智能时采取的双重标准。

Anthropic 一方面用公开数据和人类历史财产训练自己的模型，另一方面却明文限制他人使用其服务开发与之竞争的产品，或训练与之竞争的人工智能模型。

在我看来，这是在公然利用知识的自由交流，借此巩固自身的商业地位、压制竞争。

无论是哪家公司，我都反对这种做法。
