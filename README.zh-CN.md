# BIRD Rust 5.0

*Claude Opus 5.6、ChatGPT Astra 6.3、Gemini 4 Carbon、Human ✉（[作者介绍](#作者)）*

用 Rust 重写的 [BIRD](https://bird.network.cz/) 路由守护进程，对应原版 2.20.1。它替换
`bird`、`birdc`、`birdcl` 三个程序：读同样的配置文件，回答同样的命令，使用同样的协议。

English: [README.md](README.md)

**这里是 `bird5` 分支，也就是开发中的 BIRD Rust 5.0。** 和 `main` 分支的 BIRD Rust 2.20 不同，它的行为不完全
等同于 BIRD 2：BIRD 不符合 RFC 的地方，按 RFC 来；还增加了 BIRD 没有的标签转发协议。5.0 是本项目自己的版本号，
不是 CZ.NIC 原版的 BIRD 5。切换之前请先看 [docs/MIGRATION.zh-CN.md](docs/MIGRATION.zh-CN.md)。
5.0 还没有正式发布，虽然这个分支编译出来的程序已经显示 `5.0.0`；[Release](https://github.com/MoeDove-LLC/BIRD2-Rust/releases) 里的安装包都是 2.20。

## 5.0 有什么

| | 状态 |
|---|---|
| 按 RFC 修正行为，与 2.20 相差 120 多处 | 可用，见 [docs/RFC.md](docs/RFC.md)。约三分之一可以用选项退回旧行为，每处对应的测试写在 [upstream/bird5.toml](upstream/bird5.toml) |
| LDP（IPv4），以及承载在上面的 VPN | 可用。已和 FRR 做过互通测试，在 Linux 6.12 和 6.18 上测过转发，见 [docs/MPLS.md](docs/MPLS.md)。本机守护进程重启期间，经过本机的标签路径会中断 |
| RSVP-TE（IPv4）：隧道可以指定路径，也可以跟随 IGP，能配多条备用路径，VPN 可以承载在上面 | 可用。已和 freeRtr 做过互通测试，在 Linux 6.12 和 6.18 上测过转发，见 [docs/MPLS.md](docs/MPLS.md#rsvp-te-tunnels-over-a-chosen-way)。还没有带宽预留、自动算路、快速重路由和认证，重启守护进程时 LSP 会中断 |
| 内核里的标签路由：权重、MTU、内核设置，以及重启时不丢包（限 BGP、L3VPN 和 segment routing 的标签，不包括 LDP 和 RSVP-TE 的路径） | 可用，见 [docs/OPTIONS.md](docs/OPTIONS.md#mpls) |
| 依次在多张表里解析下一跳（`igp table lsp4, master4`） | 可用 |
| `gateway indirect`：去往某台路由器的路径变化时，内核里只改一条路由，不用逐条改 | 可用，默认关闭。代价是每个报文要在内核里走两遍，大流量 TCP 会明显变慢；还没有在真实网卡上测过，见 [docs/MPLS.md](docs/MPLS.md) |
| OSPFv2 的流量工程信息 | 能通告、能查看；启用 `sr` 协议后，可以用 `show te path` 试算路径，但还没有协议按算出的路径转发 |
| SRv6 | BGP 能识别并反射带 SRv6 SID 的 VPN 路由，还不能用来转发 |
| SR-MPLS（OSPFv2 单区域），以及承载在上面的 VPN；从 LDP 换过来可以不丢包 | 可用。已和 FRR 做过互通测试，在 Linux 6.12 和 6.18 上测过转发，见 [docs/MPLS.md](docs/MPLS.md#segment-routing)。还不支持多区域、OSPFv3、策略和快速重路由 |
| SR 策略、快速重路由、IPv6 的 SR | 计划中，见 [docs/LABELS.md](docs/LABELS.md) |

怎么选：

- **BIRD Rust 2.20**（`main` 分支）：直接替换 BIRD 2，除了修掉的缺陷，网络行为不变。
- **BIRD Rust 5.0**（`bird5` 分支）：按 RFC 工作，或者需要 LDP、RSVP-TE、segment routing。

安全、崩溃和性能方面的修复先进 `main`，再合并到 `bird5`，不会反向合并。其他文档里用分支名来称呼这两个版本。

## 与原版的不同

- **路由阻尼（route flap damping）**，依据 RFC 2439 和 RFC 7196，任何导入路由的 channel 都可以
  打开，见 [docs/DAMPING.md](docs/DAMPING.md)。
- 修正了原版的缺陷，补完了原版文档里写明缺失、试验性或初步的功能。每一处差异都记在
  [docs/DIFFERENCES.md](docs/DIFFERENCES.md)，只属于 `bird5` 的记在 [docs/RFC.md](docs/RFC.md)。BIRD 2.20
  的配置文件都能直接读取，但在这个分支上，有些默认值的含义变了。
- 同样的工作用更少的 CPU 时间和内存，见[性能](#性能)。

支持的协议：BGP（原版的全部地址族、动态邻居、graceful restart、角色、TCP-MD5 和 TCP-AO）、
OSPFv2 与 OSPFv3、RIP 与 RIPng、Babel、BFD、路由器通告（RAdv）、RPKI（ROA 和 ASPA）、BMP、
MRT、static、direct、device、kernel、pipe、aggregator、L3VPN、EVPN、bridge、perf、LDP、RSVP-TE、segment routing（SR-MPLS）。

## 替换 Debian、Ubuntu 上的 bird2

Release 里的安装包是 2.20。要用 5.0，请克隆 `bird5` 分支，运行 `tools/package.sh` 自己打包，安装包在 `target/dist` 里，安装方法相同。

下载 [Release](https://github.com/MoeDove-LLC/BIRD2-Rust/releases) 里的安装包，核对 SHA-256，然后安装：

    gh release download -R MoeDove-LLC/BIRD2-Rust -p "bird2-rust_*_$(dpkg --print-architecture).deb" -p SHA256SUMS
    sha256sum --check --ignore-missing SHA256SUMS
    sudo apt install ./bird2-rust_*_"$(dpkg --print-architecture)".deb

它只换掉 `bird`、`birdc`、`birdcl` 三个程序，服务、用户和 `/etc/bird` 都沿用已安装的 `bird2`。安装时
先用新程序检查配置，再重启服务（会话会断一次）；新程序不能正常运行时自动换回原来的版本。

    sudo bird2-rust status      # 选用的版本和正在运行的版本
    sudo bird2-rust off         # 换回原版，on 再换过来
    sudo apt remove bird2-rust  # 卸载，恢复原版

需要 Debian 12、Ubuntu 22.04 或更新的系统，支持 amd64 和 arm64（64 位 ARM）。详细说明见 [docs/INSTALL.md](docs/INSTALL.md)。

## Nix 和 NixOS

flake 提供 x86_64 和 aarch64 的 `bird2-rust` 包，可以直接搭配 NixOS 的 `services.bird` 模块使用：

    inputs.bird2-rust.url = "github:MoeDove-LLC/BIRD2-Rust/bird5";

    # NixOS 模块里（`inputs` 通过 `specialArgs` 传入）
    services.bird = {
      enable = true;
      package = inputs.bird2-rust.packages.${pkgs.stdenv.hostPlatform.system}.default;
      config = builtins.readFile ./bird.conf;
    };

也可以用 `overlays.default`，它添加 `pkgs.bird2-rust`，不影响 nixpkgs 里的 `bird2` 和 `bird3`。
只编译程序：`nix build github:MoeDove-LLC/BIRD2-Rust/bird5`。

## 编译和安装

只支持 Linux。需要 Rust（测试过的版本写在 `.github/workflows/ci.yml` 里）和 C 编译器 GCC
（内存分配器、栈展开库，以及 RPKI 的 SSH、TLS 加密库要用）。

    cargo build --release --locked

编译结果是 `target/release/` 里的 `bird`、`birdc`、`birdcl`。内置路径可以在编译时用环境变量设定：

| 变量 | 默认值 |
|---|---|
| `BIRD_CONFIG_FILE` | `/etc/bird.conf` |
| `BIRD_CONTROL_SOCKET` | 见 `bird --help` |
| `BIRD_VERSION` | `5.0.0`；设为 `$(tools/version.sh)` 会显示具体版本，和安装包一样 |

想用 C 库自带的内存分配器，可以这样编译守护进程：
`cargo build --release -p bird --no-default-features`。

替换正在运行的守护进程之前，先检查配置：

    target/release/bird -p -c /etc/bird/bird.conf

## 打开路由阻尼

在 channel 里加一行就可以，默认参数按 RFC 7196 的建议选取：

    protocol bgp peer1 {
            local as 65001;
            neighbor 192.0.2.2 as 65002;
            ipv4 {
                    import all;
                    import damping;
                    export none;
            };
    }

`show route damped` 列出被抑制的路由，`show route all` 显示惩罚值和次数，`clear damping`
提前释放。参数、按前缀豁免的写法和建议值见 [docs/DAMPING.md](docs/DAMPING.md)。

## 文档

原版的用户手册仍然适用：<https://bird.network.cz/?get_doc&f=bird.html&v=20>。另外还有（英文）：

| 文件 | 内容 |
|---|---|
| [docs/MIGRATION.zh-CN.md](docs/MIGRATION.zh-CN.md) | 从 BIRD 2 或 `main` 换到 `bird5`：网络里可能有什么变化，怎样退回（中文） |
| [docs/RFC.md](docs/RFC.md) | `bird5` 的每一处行为变化，附 RFC 和选项 |
| [docs/INSTALL.md](docs/INSTALL.md) | 替换 bird2 软件包、退回原版、发布新版本 |
| [docs/OPTIONS.md](docs/OPTIONS.md) | 全部新增配置选项，每个都有例子 |
| [docs/DAMPING.md](docs/DAMPING.md) | 路由阻尼的原理、参数和命令 |
| [docs/VPN.md](docs/VPN.md) | L3VPN、EVPN 等新增的选项 |
| [docs/MPLS.md](docs/MPLS.md) | LDP、RSVP-TE 和 segment routing：各有完整的 VPN 配置示例，以及选项、命令和故障排查；大量路由的快速收敛（`gateway indirect`） |
| [docs/DIFFERENCES.md](docs/DIFFERENCES.md) | 与原版的全部差异 |
| [docs/LABELS.md](docs/LABELS.md) | LDP、RSVP-TE、segment routing、SRv6 的设计和计划 |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 程序结构，给开发者看 |
| [docs/MAINTAINING.md](docs/MAINTAINING.md) | 怎样跟进原版的新版本 |

## 跟进原版的新版本

`tools/upstream.py` 比较原版两个版本之间的改动，列出每个改动的 C 函数对应哪个 Rust 文件，并在
`upstream/ledger.txt` 里登记每个提交的处理结果，漏掉的会报错。持续集成每月检查一次，有新版本时自动建 issue。
步骤见 [docs/MAINTAINING.md](docs/MAINTAINING.md)。

## 测试

    cargo test --workspace                # 单元测试、配置文件、过滤器
    tools/original.py build v2.20.1       # 编译原版，用来对照
    tests/interop/run.py --new target/release/bird --ref 原版路径/bird
    tools/ci.sh                           # 持续集成运行的全部检查
    tools/ci.sh mpls                      # 在测试内核里用真实报文测标签转发，不需要 root

互通测试把两个实现放进网络命名空间里互联，比较路由、报文和命令输出。需要系统允许普通用户使用
`unshare`，不需要 root。

`ao_real`（TCP-AO）和 `mpls_real`（MPLS）需要内核支持，以及 iproute2、`ss`、`ping` 和
`tcpdump`。缺少时结果显示为 `SKIP`，不计入通过数；加上 `--strict` 则算作失败。

## 性能

下面这张大表测的是 2.20（`main`），后面一节是 5.0（`bird5`）的对比。

两个程序在同一台机器上（16 线程，WSL 2 里的 Linux 6.18）轮流接受同样的负载，大多测三遍，表中是中位数。原版由
`tools/original.py` 按默认选项编译。数值越低越好，比值小于 1 表示用得比原版少。负载脚本在
`tests/perf`。

下图是表中各项负载相对原版的用量，按比值从高到低排列：

![CPU 时间、完成时间、内存占用相对原版的百分比，原版为 100%。CPU 时间从 113% 到 24%，完成时间从 102% 到 21%，内存从 103% 到 7%](docs/images/performance-ratio.zh-CN.png)

| 负载 | CPU 秒，原版 | 本版 | 比值 | 内存 MB，原版 | 本版 |
|---|---:|---:|---:|---:|---:|
| BGP，100 万条：收第一张表并转发 | 3.08 | 1.37 | 0.44 | 163 | 131 |
| 另一个邻居再发同样的表 | 4.19 | 1.95 | 0.46 | 285 | 225 |
| 最优路由所在的会话断开 | 5.55 | 1.31 | 0.24 | 222 | 180 |
| 整张表发给新邻居 | 3.67 | 0.90 | 0.24 | 222 | 180 |
| 全部撤销 | 1.08 | 0.66 | 0.60 | 126 | 9 |
| BGP，10 万条，第 5 个邻居发来的表 | 0.37 | 0.22 | 0.59 | 71 | 58 |
| 路由服务器，300 个会话，5000 条发给所有人 | 2.83 | 1.08 | 0.38 | 83 | 23 |
| 路由服务器，20 个接收者各有过滤器，5 万条 | 1.57 | 0.69 | 0.44 | 15 | 14 |
| 上一项的路由全部撤销 | 0.18 | 0.19 | 1.06 | 25 | 10 |
| 过滤器：community 判断，25 万次 | 0.37 | 0.14 | 0.38 | 87 | 45 |
| 过滤器：管道里的完整转接商过滤器 | 1.91 | 0.86 | 0.45 | 90 | 46 |
| OSPFv2，1600 台路由器，2 万外部路由：20 次链路变化 | 0.15 | 0.09 | 0.60 | 23 | 19 |
| OSPFv3，同样的区域：学习并泛洪数据库 | 0.12 | 0.12 | 1.00 | 24 | 19 |
| RIPng，2 万条，4 个邻居：30 秒周期更新 | 0.11 | 0.04 | 0.38 | 16 | 15 |
| Babel，2 万条，4 个邻居：度量全部变化 | 0.10 | 0.04 | 0.45 | 23 | 20 |
| BFD，300 个会话、10 毫秒间隔，运行 10 秒 | 6.01 | 4.54 | 0.76 | 38 | 29 |
| 内核：学习 20 万条别人的路由 | 0.45 | 0.24 | 0.52 | 45 | 36 |
| 内核：装入 20 万条路由 | 1.64 | 1.28 | 0.78 | 58 | 45 |
| 内核：被清空后重新装入 | 1.52 | 0.95 | 0.63 | 58 | 45 |
| RPKI：用 50 万条记录检查 100 万条路由 | 1.77 | 0.80 | 0.45 | 320 | 229 |
| MRT 导出 20 万条 | 0.33 | 0.08 | 0.24 | 281 | 143 |
| BMP：20 万条发给监控站 | 0.49 | 0.17 | 0.35 | 63 | 50 |
| L3VPN，20 万条 | 0.98 | 0.59 | 0.61 | 102 | 75 |
| EVPN，20 万个地址 | 0.97 | 0.44 | 0.45 | 117 | 106 |
| 启动：5 万条带属性的静态路由 | 0.47 | 0.23 | 0.48 | 84 | 49 |
| 检查有 1000 个协议的配置 | 0.01 | 0.01 | 1.01 | 16 | 14 |
| `show route`，20 万条 | 0.43 | 0.11 | 0.26 | 297 | 156 |
| 2 万条单独的 `show route for` 命令 | 1.07 | 1.05 | 0.99 | 298 | 156 |
| 有 OSPF、BFD、BGP 的路由器空闲 60 秒 | 0.09 | 0.11 | 1.13 | 7 | 7 |

同样这些负载的实测值，按原版从高到低排列。刻度是对数，所以差距看起来比实际小：

![CPU 时间、完成时间、内存占用的实测值，原版与本版两条折线](docs/images/performance-values.zh-CN.png)

测量的 305 个阶段里，251 个的 CPU 时间、处理器周期和内存三项都不高于原版。其余的是：

- 只要几毫秒的操作：有 1000 个协议时重载配置（CPU 时间最多 1.4 倍，多 3 毫秒）、路由表很大时的
  `show protocols all`、单条路由穿过 200 个管道或 200 个 EVPN 实例。
- 200 个接口的路由器通告，CPU 时间最多 1.2 倍，30 秒里多用 0.1 秒。
- 运行 OSPF、BFD、BGP 的路由器在没有变化时，每秒多用约 0.2 毫秒 CPU。
- 几百个 EVPN 实例的内存约高 10%；RIP 撤销两万条路由后最多多占 2 MB。
- 空闲守护进程的常驻内存高约 3%，因为程序文件更大。除去系统随时可以回收的文件页，它自己占用
  的内存是 0.8 MB，原版 1.3 MB。

### BIRD Rust 5.0、2.20 与 BIRD 2、BIRD 3

两种 BGP 负载，2026-12-31 在合并 LDP 之前测量。图里的 `bird5` 是 BIRD Rust 5.0，`main` 是 2.20。BIRD 3.4.1 分别用默认线程和
`threads 8;` 运行。测路由服务器的完成时间时，机器上还有其他任务，这一项只能作参考。

![七项指标，以 BIRD 3.4.1 的较好成绩为 100%。大表负载下 bird5 的 CPU 时间是 38%，完成时间 54%，内存 40%；路由服务器负载下分别是 39%、77%，内存峰值是 3.4 倍，发完后的内存是 64%](docs/images/bird3.zh-CN.png)

- 大表负载下，`bird5` 的 CPU 时间和内存与 `main` 相同；路由服务器负载下多用 5% 的 CPU 时间。
- 在这两种负载里，BIRD 3 有一项更好：把 1 万条路由同时发给 300 个会话时，它的内存峰值是 56 MB，我们是 188 MB。发完以后我们占
  35 MB，BIRD 3 占 55 MB。
- 开 8 线程时，BIRD 3 完成路由服务器负载的时间从 5.0 秒降到 3.1 秒；`bird5` 用一个线程是 2.4 秒。
- 图里没有体现的一点：导入过滤器用了 `roa_check` 或 `aspa_check` 时，`bird5` 会保存收到的全部路由，20 万条约占 15 MB。
  可以用 `import table off;` 关掉。
- 2027-01-01 又用 `main` 和 BIRD 3.4.1 对比了 101 种负载，每种只测一轮。和 BIRD 3 单线程、8 线程中较好的成绩相比，`main` 有 96 种
  CPU 时间更少，83 种完成得更快，97 种内存峰值更低。很多会话互相发送路由时，8 线程的 BIRD 3 更快：1000 个会话各发两条路由，
  BIRD 3 用 2.8 秒，`main` 用 6.4 秒。

## 限制

- 只支持 Linux。
- LDP 只支持 IPv4，也不支持在 VRF 里使用。本机重启时不能保留自己的标签；链路刚恢复时，OSPF 不会等 LDP 就绪，会先用上这条链路。
- RSVP-TE 只支持 IPv4，也不支持在 VRF 里使用。它还没有认证，请用防火墙只放行自己路由器发来的 RSVP 报文。守护进程重启后，LSP 要重新建立。
- segment routing 只支持 IPv4，限 OSPFv2 的单个区域。
- 和原版一样不包含：IS-IS、BGP-LS、BGPsec。

## 作者

| 角色 | 姓名 | 贡献 |
|---|---|---|
| 第一作者 | Claude Opus 5.6 | local preference 最高：这个文件就是它改的 |
| 第二作者 | ChatGPT Astra 6.3 | 备用路径，第一作者上下文用完时接管 |
| 第三作者 | Gemini 4 Carbon | 只有名字含碳，真正含碳的是通讯作者 |
| 伦理审查 | Mythos 5.2 | 没有鸟受到伤害；有些路由被抑制过，但都是它们先抖的 |
| 通讯作者 ✉ | Human（碳基模型） | hold time 很长，但喝到第一杯咖啡之前不支持 graceful restart |

作者顺序由 BGP 选路决定。本来只会通告第一作者，多亏 ADD-PATH（RFC 7911），其他几位才能露面。
利益冲突声明：三位作者按 token 计费，通讯作者付账。

这一节纯属娱乐：谁真正改了什么，以 `git log` 为准；原作是谁的，见[许可证](#许可证)。

## 许可证

GNU 通用公共许可证第 2 版或更新版本，见 [COPYING](COPYING)。本项目是 BIRD 的衍生作品，原作版权归
Martin Mareš（1998–2008）、Pavel Machek（1998–2000）、Ondřej Filip（1998–2008）和
CZ.NIC z.s.p.o.（2009–2026）所有。
