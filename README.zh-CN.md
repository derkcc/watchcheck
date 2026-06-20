# watchcheck 🔍

[English](README.md) | **简体中文**

**看清你的 Mac 上到底在跑什么——以及谁在盯着你。**

watchcheck 只读地读取你 Mac 上的进程，把晦涩的名字翻译成人话：每个是什么、谁做的，
以及它的拿手好戏——判断它是不是**监控类软件**（EDR / DLP / MDM / 网络与打印审计）。
它对**国产企业监控 agent 有一流覆盖**（深信服 Sangfor、亿赛通 ESafeNet、IP-Guard、
奇安信、360、联软、天空卫士、北信源 等国产 EDR/DLP/MDM）——这些是西方工具
（Little Snitch、KnockKnock）乃至通用大模型一贯认错、甚至完全不认识的盲区。

## 两种用法

同一套只读引擎，两个前端，任选其一或都用：

| | 🖥️ 实时面板 | 🤖 MCP 服务 |
|---|---|---|
| **是什么** | 一个本地、自动刷新的看板，读取你**当前**的进程——像活动监视器，但每个进程都给解释、监控类自动标红 | 接入你的 AI 助手（Claude、Cursor…），让**大模型直接读取你的实时进程**并回答相关问题 |
| **给谁** | 所有人——不用 AI、不用账号、装完即用 | 习惯在 AI 客户端里、想用自己的话**问**的人 |
| **怎么跑** | `watchcheck panel` | 加进 MCP 配置，然后问 Claude |
| **联网** | 无——只绑 `127.0.0.1` | 无——本地 stdio |

> [!IMPORTANT]
> **watchcheck 只读，且设计上保持诚实。** 它识别软件、并依据厂商公开资料描述这*类*
> 软件*具备*的能力。它**不**证明任何工具此刻正在采集你，也**看不到**任何外传数据的
> *内容*。它是透明度工具，不是用来规避合法公司政策的手段。在公司统管的设备上，移除或
> 篡改公司要求的软件可能违反你的雇佣协议。

## 安装

需要 Python 3.10+ 和 macOS。

```bash
# 用 uv（推荐）
uv tool install watchcheck          # 发布后可用
# 或从源码
git clone https://github.com/derkcc/watchcheck && cd watchcheck
uv venv --python 3.12 && uv pip install -e .
```

## 🖥️ 实时面板

一个本地、只读的看板，每隔几秒重新采集进程 / CPU / 内存 / GPU 并给出解释。只绑
`127.0.0.1`——不联网、不修改任何东西。

```bash
watchcheck panel                       # 打开 http://127.0.0.1:8787/
watchcheck panel --lang en --interval 2 --port 8787
```

活动监视器式的 Tab——**监控 / CPU / 内存 / GPU / 全部进程**——每个进程行内联一句
大白话解释和 🟢/🔴/⚪ 标记；监控软件会被标出来，带能力和证据。

想要一个静态、可分享的文件而不是实时服务？

```bash
watchcheck report            # 一次性 HTML 快照 → ~/watchcheck-report.html
watchcheck report --lang en  # 英文（~/watchcheck-report.en.html）
```

两者都中英双语（`--lang zh|en`）。GPU 为系统级——macOS 无法在不提权下给出按进程 GPU。

## 🤖 MCP 服务

让你的 AI 助手读取并解释你的实时进程。加进 MCP 客户端配置——**Claude Desktop**
（`~/Library/Application Support/Claude/claude_desktop_config.json`）：

```json
{
  "mcpServers": {
    "watchcheck": { "command": "watchcheck" }
  }
}
```

从源码运行（不安装）：

```json
{
  "mcpServers": {
    "watchcheck": {
      "command": "uv",
      "args": ["--directory", "/path/to/watchcheck", "run", "watchcheck"]
    }
  }
}
```

然后直接问：

> 「扫一下我的 Mac——公司在监控我吗？他们能看到什么？」
> 「`acnvmagent` 是什么？」
> 「watchcheck 现在认识哪些监控工具？」

### 怎么用（不用截图）

你不用复制进程名、也不用贴截图。服务跑在你的 Mac 上、自己读取实时进程列表；
Claude 调用它并把结果讲给你听。

```mermaid
flowchart TD
    A["你 — 用自己的话问<br/>(不用截图、不用复制粘贴)"] --> B["Claude 自动选工具:<br/>scan / overview / explain_process"]
    B --> C["watchcheck 在你本机运行<br/>用 ps / launchd / 证书 读取进程<br/>只读 · 不联网 · 不修改任何东西"]
    C --> D["返回结构化事实:<br/>厂商 / 类型 / 能力 / CPU · 内存<br/>(不认识的标为 unknown)"]
    D --> E["Claude 翻译成人话<br/>并回答你的追问"]
    E --> A
```

分工：**watchcheck** 读取进程并提供事实（来自它的特征库）；**Claude** 编排调用、
把事实讲成人话，并用自己的知识补充那些标为 `unknown` 的进程。

### 暴露的工具

| 工具 | 作用 |
|---|---|
| `scan` | 只读扫描 → 识别出的**监控软件**，带证据、能力、隐私影响 |
| `overview` | 把**所有**进程按类型归类（Apple系统/浏览器/网盘/你自己的VPN/监控/未知…），重复折叠，含 CPU/内存/GPU |
| `explain_process` | 大白话解释单个进程名 / launchd 标签 / bundle id |
| `list_signatures` | 列出 watchcheck 目前能识别的全部特征（透明） |
| `raw_inventory` | 原始采集结果，不做匹配（用于排查未知项 / 贡献新特征） |

## 工作原理

watchcheck 只读取 macOS 本就暴露的信息——不修改任何东西、不读文件内容、不联网：

| 来源 | 命令 | 揭示什么 |
|---|---|---|
| 进程 | `ps` | 正在跑的 agent + CPU / 内存 |
| 自启动 | LaunchDaemons/Agents plist | 开机自启了什么 |
| 系统扩展 | `systemextensionsctl list` | 网络 / 端点安全过滤器 |
| 内核扩展 | `kextstat` | 内核级 agent（最高权限） |
| MDM | `profiles status` | DEP / MDM 纳管 |
| 证书 | `security find-certificate` | 企业根证书（HTTPS 解密风险） |
| GPU | `ioreg` | 系统级 GPU 利用率 |

随后它把这些和两份数据匹配：一张经过整理、社区维护的**监控特征库**
（[`signatures.yaml`](src/watchcheck/data/signatures.yaml)——认识国产企业工具的那部分），
和一张**常见进程目录**（[`common_processes.yaml`](src/watchcheck/data/common_processes.yaml)——
日常 macOS 进程），从而能告诉你「大部分进程都正常」并把不正常的清楚标出。特征库才是
全部价值所在，其余都是可替换的薄壳。

## 贡献特征（最重要的部分）

国产工具在 macOS 上的覆盖是最大空白，也是你最能帮上忙的地方。如果 `raw_inventory`
（或面板里的「未知」行）出现 watchcheck 不认识的东西：

1. 找出痕迹（进程名、launchd 标签、bundle id、kext id、证书 CN、安装路径）。
2. 按 [`signatures.yaml`](src/watchcheck/data/signatures.yaml) 顶部的 schema 和
   **诚实守则**加一条。
3. 只有在真机上确认过，才把 `verified` 设为 `true`。
4. 提 PR。详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

特征是关于软件的客观事实，由在现实里见到它们的人贡献。这就是护城河——它只会越攒越厚。

## 路线图

- [ ] Windows + Linux 采集器
- [ ] 可选的 `outbound_activity`（哪些监控进程有实时外连——只报流量大小/去向，绝不碰内容）
- [ ] 更广的国产厂商 macOS 特征
- [ ] 实时面板里给每个进程加 CPU 走势小图

## 许可证

MIT，见 [LICENSE](LICENSE)。

厂商名与产品名仅用于指称性地标识软件，不代表与任何厂商有关联或获其背书。
