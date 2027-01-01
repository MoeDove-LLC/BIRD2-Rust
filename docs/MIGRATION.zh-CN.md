# 从 BIRD 2 或 main 换到 bird5

English: [MIGRATION.md](MIGRATION.md)

BIRD 2 和 `main`（BIRD Rust 2.20）有些地方不符合 RFC，`bird5`（BIRD Rust 5.0）改成按 RFC 来。大多数改动只是修正，平时感觉不到。
这里只讲可能影响现网的：原来好好的网络，换过来之后可能少路由、断会话，或者流量换路径。每处改动的说明在
[RFC.md](RFC.md)（英文），文末有[概览](#全部改动)。

`bird5` 还没有正式发布，编译方法见 [README.zh-CN.md](../README.zh-CN.md)。

## 什么不变

- **配置文件**可以先用新程序检查。新程序会拒绝 `aggregator` 没写 `merge by`、`perf` 没写 channel、EVPN 的 VLAN 范围在标签
  4294967295 处重叠等配置，还要注意下文第 7、9 条。用 `from` 派生的 BGP 会话会继承显式设置，按自己的配置计算默认值。
  对于联盟外的外部邻居，每个地址族都要在父配置或子配置中明确写出导入和导出策略。
  如果由子配置指定邻居地址，模板里写 `neighbor as 65002;`。用 `neighbor :: as 65002;` 占位会在读取模板时报错。
- **程序和路径**：`bird`、`birdc`、`birdcl` 仍接受原有的命令行参数。安装包只替换 `bird2` 的这三个程序，服务、用户和 `/etc/bird`
  都不动，见 [INSTALL.md](INSTALL.md)。
- **命令**：BIRD 2 的命令都在。有些输出会多几行，例如路由下面的 `not used: ...`；版本号是 `5.0.0`，有脚本检查版本的要留意。
- **邻居**可以继续用 BIRD 2、`main` 或其他软件。

从 BIRD 2 换过来，还会一并得到 `main` 的各种修正，见 [DIFFERENCES.md](DIFFERENCES.md)。

## 切换之前要看的

影响面大的排在前面。**检查**里的命令在 BIRD 2 上就能用。能恢复旧行为的地方标了**退回**，选项写在哪里见[下一节](#兼容选项)。

**1. 静态路由和直连路由要求链路正常。** `static`、`direct` 的路由，出接口没有载波就会撤销，BGP 也随之撤销，
比如网线拔了，或者网桥的所有端口都没有链路。以前要等接口被 down 掉才撤。\
检查：`birdc show interfaces`，找 `AdminUp LinkDown` 的接口。退回：`check link off;`

**2. 下一跳不可达的 BGP 路由不再使用。** 以前这种路由会以 `unreachable` 写进内核，还照样通告给邻居。现在邻居收不到，流量会改走
掩码更短的路由（如果有）。重点看这几种情况：

- 路由反射器、路由收集器没跑 IGP，不知道下一跳怎么走：这些路由一条都不会发出去；
- 用静态路由丢弃流量时，显式配置的 `unreachable` 会继续查下一张 IGP 表，在最后一张表里才算主动丢弃。要在首次匹配时停止查找，用 `blackhole`。
- 用过滤器设置了 `gw` 或 `ifname` 的路由：对应接口不存在或没有链路时，路由不生效。

检查：`birdc 'show route where source = RTS_BGP && dest = RTD_UNREACHABLE'`。退回：递归查找失败时可用 `allow unresolved next hop;`。
对于过滤器指定的下一跳，只有直连 BGP 会话可以用 `check link off;` 忽略载波丢失。多跳会话（iBGP 的默认方式）仍会检查链路状态。
接口不存在时，路由始终不可用。

**检查用作黑洞下一跳的静态路由。** 在唯一一张或最后一张 IGP 表中显式配置 `route 192.0.2.254/32 unreachable;`
仍会丢弃流量。使用多张表时，后续表中的匹配项可能让流量继续转发。要在首次匹配时静默丢弃，用 `blackhole`。
需要返回管理性拒绝消息时用 `prohibit`。

```bird
protocol static {
        ipv4;
        route 192.0.2.254/32 blackhole;
}
```

先检查主表，再加上 `table 表名`，按 BGP 的 `igp table` 逐张检查。

    birdc 'show route where source = RTS_STATIC && dest = RTD_UNREACHABLE'

**3. 内核拒收的路由，BGP 不再通告**，例如 `krt_prefsrc` 不是本机地址。日志里的 `File exists` 无法证明路由已经装好。
检查内核中的路由和 metric，看是否与其他程序冲突。\
检查：`birdc show route | grep ' ! '`。退回：`allow uninstalled routes;`

**4. 按 MED 选出的路由可能不同。** 除了排序表，`deterministic med` 默认打开。同一个网段从某个邻居 AS 收到多条 MED 不同的路由，同时又从别的 AS
收到路由时才有影响。同一个 AS 里的路由器，这个选项应当一致。\
检查：`birdc 'show route where defined(bgp_med)'`，或者先在 BIRD 2 上打开 `deterministic med on;` 试试。退回：`deterministic med off;`

**5. 对端关掉的会话，恢复得更慢。** 收到对端的 Cease（关闭、删除、拒绝）之后，重连间隔从 5 秒逐步拉长到 5 分钟，大约三天后不再主动连。
对端自己来连，会话马上就能恢复；但如果对端配了 `passive`，或者在防火墙后面，可能要在本机执行 `birdc restart 会话名`。
如果一端要求的能力（capability）另一端没有，本机就不再主动重连。\
检查：有没有从不主动连接的邻居。退回：`refusal damping off;`

**6. 邻居失联后，它的路由撤得更早。** 有的邻居启用了 long-lived graceful restart，要求会话断开后把路由再保留很久。现在只有本机
配置了才会照做。没启用长时恢复时，未确认路由的默认保留时间从首次断线算起，通常为 180 秒，回连的邻居报告自己重启时为 360 秒。
邻居通告的 Restart Time 还可能让重连等待提前结束。启用长时恢复后，默认从会话重建时开始等 End-of-RIB，超时后符合条件的路由
可转入长时恢复。把 stale time 设为零只取消额外的 End-of-RIB 等待上限。\
检查：`birdc show protocols all | grep 'LL stale time'`。退回：`long lived graceful restart aware; hold timer graceful;
graceful restart stale time 0;`

**7. BGP 会保留收到的路由以便重新验证。** 导入过滤器直接或通过函数调用 `roa_check` 或任一种 `aspa_check` 时，必须有导入表。
即使关闭了自动重验，也要删掉这些 channel 的 `import table off;`。仅在导出时验证则没有这项要求。
新增验证时如果没有完整的原始路由，用 `birdc configure`，不要加 `soft`。旧的导入结果可能先被撤掉，等路由刷新或重建会话后才恢复。

自动重验在本地重放导入表里的原始路由。导出方向的自动重验需要导出表，或将 `rpki reload interval` 设为正值。
启用自动重验时，相应方向的已有路由会重新经过整个过滤器。启用后，过滤器开始使用另一张验证表，
或在同一张表上新增一种检查，即使用 `configure soft` 或撤销也会触发重验。
[`aspa_check_session`](OPTIONS.md#filters) 和普通 ASPA 查询算两种检查。
用 `configure soft` 时，仅删除一项检查或改变普通 ASPA 查询的方向不会触发重验。
对于 IPv4 和 IPv6 单播，`configure soft timeout` 还会检查能否保留撤销时需要的原始路由。
若因此拒绝重载，见 [channel 选项](OPTIONS.md#channels)。

**8. 路由服务器默认会转发带 NO_EXPORT、NO_ADVERTISE 的路由**，从一个 `rs client` 发给其他 `rs client`。
带 LLGR_STALE 的路由仍然要求接收方支持长时优雅重启。\
检查：`birdc 'show route where (65535, 65281) ~ bgp_community || (65535, 65282) ~ bgp_community'`。退回：`interpret communities;`

**9. OSPFv2 默认兼容 RFC 1583**，BIRD 2 和 `main` 默认不兼容。在多区域网络里，去往发布外部路由的路由器时只比较开销，不再先看路径属于
哪个区域。全网设置必须一致，否则可能成环。\
检查：`birdc show ospf`，看 `RFC1583 compatibility` 一行。退回：OSPFv2 用 `rfc1583compat no;`。
OSPFv3 始终关闭兼容模式，升级前删掉其中的 `rfc1583compat;` 和 `rfc1583compat yes;`。

**10. OSPF 边界路由器会丢弃发往汇总网段空闲部分的流量。** `networks` 中已激活的范围和 `external` 中已通告的范围
可能会在内核里装一条 unreachable 路由，/0 除外。
如果网段里有一部分其实在别处，以前靠默认路由才走得通，现在就不通了。如果 BGP、RIP 这类优先级较低的协议也有这个网段本身的路由，
它会输给这条 unreachable 路由，也不再对外通告。\
检查：在配置里搜 `networks` 和 `external`。退回：`discard routes no;`

**11. NSSA 里的路由变多。** 默认会收到其他区域的汇总路由、下一跳在本区域内的外部路由，以及 7 类 LSA 发布的默认路由。
如果还有边界路由器沿用旧的默认设置，区域内的路由器会优先使用它通过 3 类 LSA 发布的默认路由。

**如果互联网出口在 NSSA 里，其他区域可能失去默认路由。** 边界路由器必须开启 `summary yes;`，区域内发来的默认路由也必须在 7 类
LSA 中置 P 位。如果本机发布的默认路由或同一 NSSA 中其他未置 P 位的默认路由更优，边界路由器就不会采用这条路由。
边界路由器默认发布开销为 1000 的 E1 路由，优先于任何 E2 路由。比较 E1 时，要把到转发地址的开销加到外部度量上。
例如，到转发地址的开销为 11，其他边界路由器也没有更优的默认路由时，度量 988、989 都能通过检查（总开销 999、1000），
度量 990 则不能（总开销 1001）。\
检查：在配置里搜 `nssa`。退回：用 `summary no; import external no;` 恢复旧的默认设置。如果原来已开启汇总且默认路由来自区域内，
就保持汇总开启，并在该 NSSA 的所有边界路由器上设置 `default nssa no;`。

**12. 外部路由的下一跳如果在 stub 区域或 NSSA 里，接着这个区域的 OSPF 边界路由器不再使用它。** 会遇到的情况是：两台边界路由器
共用这样一个网段，其中一台还在跑 BIRD 2，并且发布了下一跳在这个网段里的外部路由。那台也换成 `bird5` 之后，路由就回来了。\
检查：`birdc show ospf state all | grep 'external.* via '`。退回：没有选项，两台同时换。

**13. 骨干区域断开的路由器不再是边界路由器**，不会再向 stub 区域和 NSSA 发布默认路由和其他区域的路由。以前它照样把流量引过来，
却转发不出去。区域 0 里只要有一个接口是 up 的就算连着，不需要有邻居。\
检查：只有一条链路接到区域 0 的边界路由器，以及写了 `area 0` 却没有接口的配置。退回：`count inactive areas;`

**14. OSPF 会通告隧道对端的地址**（接口地址带 `peer` 的那种），对端已经失联也照样通告。如果这个地址同时又是对端的 loopback，
发给它的流量可能会进到已经不通的隧道里。\
检查：`birdc show interfaces | grep -E '/(32|128) .*opposite'`。退回：`ptp peer no;`

**15. cluster ID 相同的路由反射器，不再使用从对方客户端来的路由。** 所以每个客户端都要和每台反射器建会话。\
检查：`birdc 'show route where 192.0.2.1 ~ bgp_cluster_list'`，地址换成自己的 cluster ID。退回：`allow local cluster id;`

**16. 外部邻居发来的 flowspec 默认要经过验证。** 检查同一地址族里覆盖目的网段的单播路由、收到的发起者和 AS 路径，
还要检查所有符合条件的更具体路由，包括备选路径。未通过的规则会保留以备重验，不能往外发。\
检查：外部会话里的 `flow4`、`flow6`。退回：`validate off;`

**17. Babel 不再把路由发回它来的那条链路**，适用于 `wired` 类型（默认）的接口和点到点隧道。在 hub-spoke 组网里，
分支之间收不到彼此的报文，就会丢掉通往对方的路由。另外，有线链路最近三个 hello 丢了两个就判为中断；刚断过或刚变差过的路由恢复后，要等
10 到 40 秒才重新启用。\
检查：hub-spoke 组网和会丢包的链路。退回：`split horizon no;`、`limit 12;`、`metric smoothing 0;`

**18. RIP 使用某些长度的 HMAC 密钥时，BIRD 2 和 `main` 会拒收我们的报文。** 受影响的密钥比摘要长，但不超过一个哈希分组。
例如，SHA-1 是 21–64 字节，SHA-256 是 33–64 字节，SHA-512 是 65–128 字节。反过来，我们能收它们的报文。\
检查：有没有这么长的密码。退回：`authentication long keys whole;`

**19. VPN**：客户发来的路由如果带 NO_EXPORT 或 NO_ADVERTISE，不会再通告给其他 VRF 的客户。发出 VPN 路由时，下一跳改成本机地址，和写了
`next hop self` 一样。带多层标签的网段不会发给 BIRD 2，因为它没有办法声明自己支持。
带 SRv6 SID 的 VPN 路由，既不接收其他 AS 发来的，也不发给其他 AS。\
检查：`birdc 'show route table VPN表名 where (65535, 65281) ~ bgp_community'`。退回：和客户的会话里用
`interpret communities off;`，VPN channel 里用 `next hop keep;`、`multiple labels always;` 和 `prefix sid on;`

**20. 错误数据一律拒收**：AS_PATH 里有 AS 0 的 BGP 路由、度量值为 0 的 RIP 路由，以及某些旧设备在第一个 KEEPALIVE 之前就发来的 UPDATE。\
检查：`birdc 'show route where bgp_path ~ [= * 0 * =]'`。退回：只有最后一种可以，`allow missing keepalive;`

## 兼容选项

如果想先换程序、再逐项改行为，可以把需要的选项抄进自己的协议或模板。channel 和接口里的选项要写在每个相关的 channel、接口上。
标了 `# new` 的，BIRD 2 不认识。

```bird complete
router id 192.0.2.1;

ipv4 table sums;
flow4 table flows;
vpn4 table vpntab;
mpls domain core;
mpls table labels;

protocol device { }
protocol direct { ipv4; check link off; }
protocol static { ipv4; check link off; }

protocol bgp neighbor1 {
        local as 65001;
        neighbor 192.0.2.2 as 65002;
        deterministic med off;
        interpret communities;                  # 只对路由服务器有作用
        long lived graceful restart aware;
        hold timer graceful;                    # new
        graceful restart stale time 0;          # new
        send hold time double;                  # new
        refusal damping off;                    # new
        allow missing keepalive;                # new
        allow local cluster id;                 # new
        ipv4 {
                import all; export all;
                allow unresolved next hop;      # new
                allow uninstalled routes;       # new
                prefix sid on;                  # new
        };
        flow4 { table flows; import all; export all; validate off; };
        vpn4 mpls {
                table vpntab; import all; export all;
                next hop keep;                  # 写了 `next hop self` 的不用加
                multiple labels always;         # new
                allow unresolved next hop;      # new
                prefix sid on;                  # new
        };
        mpls { table labels; };
}

protocol ospf v2 {
        rfc1583compat no;                       # 只有 OSPFv2 有
        discard routes no;                      # new
        count inactive areas;                   # new
        area 0 {
                interface "eth*" {
                        dead 20; wait 40;       # 只在写了 `dead` 时需要：`hello` 的 4 倍
                        ptp peer no;            # new
                };
        };
        area 1 {
                nssa;
                summary no;                     # 原来就开着的，改用 default nssa no;
                import external no;             # new
                aggregate equal networks;       # new
                interface "wg*" { ptp peer no; };       # new
        };
}

protocol babel {
        ipv4;
        metric smoothing 0;                     # new
        interface "*" {
                limit 12;
                split horizon no;               # new
        };
}

protocol rip {
        ipv4;
        interface "*" {
                authentication length auto;             # new
                authentication long keys whole;         # new
                authentication fail secure;             # new
        };
}

protocol aggregator {                           # 只在用了 `aggregate to` 时需要，BIRD 2 没有它
        table master4; peer table sums; export all;
        aggregate to length 16;
        aggregate on net;
        merge by { unset(bgp_atomic_aggr); accept; };
}
```

逐一核对本机路由表、内核路由表和邻居收到的路由。同一个聚合协议实例中，输出前缀相同的路由如果接收时的 MED 不一致，
或适用 OTC 的单播路由的 OTC 不一致，该前缀的所有分组都会撤销。没有 MED 和 MED 为 0 也算不一致，导入过滤器统一改写 MED
仍然无效。BGP 导出聚合路由时，ORIGIN 不能优于参与聚合的任何一条 BGP 路由，即使合并过滤器里写了 `bgp_origin = ORIGIN_IGP;` 也一样。

之后每次去掉一行，用 `birdc configure timeout 300` 加载，按下文的方法对比，没问题再执行 `birdc configure confirm`。改动
`deterministic med`、`interpret communities`、`long lived graceful restart`、`send hold time`、`refusal damping`、
`allow local cluster id`、`import table` 可能重启会话。改 `rfc1583compat` 会重启 OSPF，改 `check link` 会重启 `direct` 协议。

用 `birdc -v` 查看回复码。返回 0005 表示请求已排队。后一次重载可以替换排队中的新配置，`birdc configure undo` 可以取消它。
排队的重载失败后，`birdc configure status` 仍可能显示 `Daemon is up and running`。请核对日志和生效的配置。
确认期限从配置生效时算起，即使旧协议还没停完。

命令返回 8010 时，用 `birdc configure status` 查看状态。待确认期间仍可检查其他文件。请在截止前确认改动，
否则 BIRD 将自动撤销。也可以用 `birdc configure undo` 提前撤销。撤销已经排队时，等它执行完再提交配置。
等待确认或排队撤销期间，BIRD 会忽略 SIGHUP。

`birdc -v configure confirm` 返回 0018 表示已确认，返回 0019 表示没有待确认的配置。超过确认期限也会返回 0019。
两种情况下退出码都是 0。避免在脚本里写 `birdc configure || birdc configure undo`。
重载失败后如果原来的撤销点仍然有效，脚本就可能撤掉上一次成功的改动。

如果日志、全局 `mrtdump` 文件或控制套接字准备失败，BIRD 会继续使用当前配置，排队后执行的重载也一样。
请保留撤销时可能要用到的 `log fixed` 文件。即使副本内容完全相同，BIRD 也会拒绝打开它。
轮转移走原文件后，如果重载时 BIRD 在原处新建了日志，撤销时可以沿用这份正在写入的文件。
通过同一目录的别名或 `./` 访问时，判断规则相同。
撤销失败后倒计时就会停止，请在下一次重载前解决问题，再执行 `birdc configure undo`。

`configure check` 返回 0020 表示配置解析和逐项只读检查通过。这些检查能发现控制入口被普通文件占用、
定长日志文件过小等问题。实际应用时，BIRD 还会检查写入冲突和文件里的写入位置标记，并绑定新入口。
若配置生效后的最后一次核对失败，BIRD 会停用受影响的监听并将配置代次写入错误消息。
请保留可接收错误级别消息的日志目标，重试前先核对当前配置。

[改动表](MIGRATION.md#all-changes)列出了可用的兼容选项。即使启用了这些选项，仍然要检查下列变化。

- 检查口令的生效时间。时钟回拨时，`generate` 和 `accept` 的时间边界均取本地时间第一次出现的时刻。
  更换口令时请避开重复时段。
- 检查 MRT 读取程序能否处理同一前缀分成多条记录的情况。路由表转储和 `messages to` 在实际写出时才打开文件，
  请在配置生效后检查输出。如果 BIRD 报告 MRT 输出不完整，请保留原文件供检查，并轮转到新文件。
  重启 BIRD 会清除进程内的标记，残缺的数据仍留在原文件中。
- 对于使用 BGP 角色的单播会话，收到时已带 OTC 的路由不会再发给上游、对等方和路由服务器，从 `l3vpn` 来的也一样。
  出联盟时新加的 OTC 必须用联盟标识。即使过滤器从路径中移除了已知的成员 AS 号，如果 OTC 仍是该成员号，路由也可能无法导出。
  改动其他会话的联盟成员配置后，BIRD 会在受影响的单播通道上重新检查 OTC，可能撤回或重新通告路由。
  上次重供以来检查过的候选，即使已撤回，也可能触发这次重供。若在同一次 `configure soft` 中修改出口过滤器，
  新策略可能立即应用到整个通道。需要推迟策略生效时，请先单独变更联盟成员。
  写了 `interpret communities off` 也仍要做第 8 条的 LLGR_STALE 检查。
- eBGP 收发路由时都移除起源验证状态（OVS）扩展社区，联盟成员之间、路由服务器客户之间也一样。iBGP 保留这项扩展社区。
- 下一跳：过滤器指定的接口不存在，或者路由经过管道绕回来、成了自己下一跳的路径，这样的路由不使用。
- RPKI 通常等到 End of Data 才发布记录。暂存记录的估算大小达到 32 MiB 时，BIRD 可能提前发布一批记录。
  此后若这次同步在 End of Data 前失败，BIRD 会撤销该来源的全部记录，包括上次成功同步的记录。
  主备缓存服务器的 Retry 间隔可以不同。切换后，只要各自上次的 End of Data 仍有效，BIRD 就保留对应的重试间隔。
- 重启前检查 MPLS 标签范围还有多少空位。无法确认归属的已有标签即使标着 `proto bird` 也会保留，范围用满可能导致新绑定失败。
  撤回或替换 MPLS 路由时，BIRD 可能额外扫描一次内核 MPLS 表，确认标签归属。
- 每条外部网桥 FDB 记录应只由一个程序写入。写入 `master` 项时如果不指定 VLAN ID（VID），目标端口所属的
  每个 VLAN 中，同一 MAC 的记录都可能受影响。如果其他程序按 VLAN 管理记录，请在 Linux 网桥和 BIRD 的 `bridge`
  协议中同时开启 VLAN 过滤，并为每条记录指定 VID。开启前先用 `bridge fdb show br br0` 检查记录，将 `br0` 换成实际网桥名。
  撤回失败后，BIRD 会在完整扫描时重试。如果其他程序在同一端口重建完全相同的记录，BIRD 无法区分。
  MAC 迁到其他端口后，旧端口上的 VLAN 副本可能残留。
- 如果路由器通告要分多个包发送，设置选项有效期时用包数乘以 `max ra interval`，再为丢包留出余量。
  检查有效期过短和超过 64 包上限的警告。将 `prefix linger time` 或 `route linger time` 设为零会立即移除相应选项。
- RIP：`demand circuit` 上的邻居没有应答，过了 `timeout time` 就算失联。把这个值调大，效果接近旧行为。
- OSPF：下一跳在 stub 区域里的外部路由（第 12 条）。转发地址只在别人能到达时才填，否则流量先到本机。几台边界路由器都能转换同一条 NSSA 路由时，只由一台通告。
- BFD 和 Babel：报文的时间间隔和内容。

## 操作步骤

**1. 保存配置和运行状态。** 备份配置及其包含的所有文件，保留原来的程序或 Rust 安装包。在新目录里把下面的脚本存为
`state.sh`，以 root 身份运行 `sh state.sh before`。脚本记录内核路由、协议状态，以及按当前策略可以导出给各个已建立的 BGP
会话的前缀。邻居实际收到哪些路由还要在对端核对。

```sh
set -eu
export LC_ALL=C
dir=$1
mkdir -m 700 "$dir"
for family in 4 6; do
        ip "-$family" route show table all proto bird > "$dir/raw"
        sort "$dir/raw" > "$dir/kernel$family"
done
birdc show protocols > "$dir/raw"
awk 'NR > 2 {print $1, $2, $4}' "$dir/raw" | sort > "$dir/protocols"
while read -r name proto state; do
        [ "$proto" = BGP ] && [ "$state" = up ] || continue
        birdc "show route export '$name'" > "$dir/raw"
        awk '/^[^[:space:]]/ && sub(/( mpls [0-9]+)? +[a-z]* *\[.*/, "")' "$dir/raw" |
                sort -u > "$dir/export.$name"
done < "$dir/protocols"
rm "$dir/raw"
```

**2. 检查配置。** 新程序不用安装，直接运行 `./bird -p -c /etc/bird/bird.conf`。看一遍警告，再对照上面的清单决定怎么处理。很多新的默认值在
BIRD 2 上就能提前试：`check link on;`、非排序表的 `deterministic med on;`、`import table on;`、`long lived graceful restart off;`、
OSPFv2 的 `rfc1583compat yes;`，以及 NSSA 里的 `summary; default nssa;`。

主配置和包含的文件要与 PID 文件、日志（含 `-D` 指定的文件和轮转后的副本）、MRT 文件及控制套接字分开。
检查 `include` 的通配模式，避免匹配启动或日志轮转时新建的文件。也要逐条检查 `ExecStartPre`，
即使是 `bird -p` 也可能写入 `-D` 指定的文件。这个文件要与 PID 文件、MRT 文件和定长日志分开。
如果用 `-u` 切换用户，给调试日志单独的路径，避免守护进程换了用户后还要重新打开刚创建的文件。
每份轮转日志的当前文件与备份路径都应独占，和 `-D` 等其他写入目标分开。轮转会直接替换备份名。
如果配置文件、输出或控制套接字的路径经过某个符号链接，即使链接只出现在目录部分，也请避免将它用作备份名。
多个只追加的日志仍可共用同一文件。

如果 `-P` 指定的是符号链接，目标文件必须已存在。BIRD 会把 PID 写入目标文件。退出时，如果目录、链接和
目标文件都未被替换，BIRD 只删除链接。需要沿用链接时，请在下次启动前重新创建。

旧版 Rust 写入第一条消息时才给 `log fixed` 文件加上位置标记。升级时，缺少标记的非空文件必须只含换行符，
且大小与配置相符（最小 16384 字节）。请先按原尺寸启动，等 BIRD 写入位置标记后再改尺寸并执行 `birdc configure`。
如果首次启动就要改尺寸，请指定新路径，保留原文件以便回退。

主控制套接字（`-s`）的路径只给一个实例用，避免并发启动。BIRD 启动时可能删除这条路径上拒绝连接的套接字。
切换用户后，守护进程仍须有权限逐级查找这条路径，并能访问 `/proc/self/fd`。请将附加 `cli` 套接字放在服务专用的运行目录。
BIRD 不会替换这些路径上已有的节点。异常退出后，先核实残留节点的归属和使用情况，再决定是否清理。
每次切换期间，暂停编辑和重载配置。

**3. 安排顺序。** 有多台路由器时，先换一台断了也不要紧的，观察一天。

- 多区域 OSPFv2 换第一台之前先写上 `rfc1583compat no;`，全部换完后再同时去掉。
- NSSA：在所有边界路由器上显式写出原有的 `summary` 设置，直到全部升级完毕（见第 11 条）。
- 两台边界路由器在 stub 区域或 NSSA 里共用一个网段：两台同时换。
- 同一个 AS 里的 BGP：所有路由器的 `deterministic med` 设成一样。
- 路由反射器：先让每个客户端和同一 cluster 的所有反射器都建好会话，或者给每台反射器配不同的 cluster ID。
- RIP 用了长密钥：最后一台换完之前，保留 `authentication long keys whole;`。
- Babel：顺序随意。

**4. 换程序。** 按转发可能中断来安排切换。如果本机的 BGP 和 `kernel` 协议都配了 `graceful restart;`，邻居也支持，
可以执行 `birdc graceful restart`，等旧进程退出后给新程序加上 `-R` 参数启动。BGP 会报告本机正在恢复（R），但在普通和长时
优雅重启中都不置转发保留标志（F）。邻居可能在重连时撤掉整个地址族的旧路由，连仍能转发的路径也要等重新通告才能恢复。

在后台启动新版 Rust 守护进程时，`bird` 会等初始配置生效后才返回成功。会话是否恢复还要另行核对。

用安装包时，`bird2-rust on` 要求新旧两个程序都能读这份配置。即使安装成功，也要用 `sudo bird2-rust status`
核对选用的版本和正在运行的版本。请先[完成切换](INSTALL.md#if-a-switch-is-incomplete)，再添加标了 `# new` 的选项，
然后执行 `birdc configure`。[`--force`](INSTALL.md#go-back) 会跳过预检，新进程启动失败时也不会自动回退。
如果切换时已保存启动输入清单，或安装包仍保留上一个 Rust 版本，原地加 `--force` 重试后，
`status` 仍会显示 `startup checks pending`。
若 `dpkg` 中途退出，请先[完成安装](INSTALL.md#updates)，再手动切换。

如果配置中定义了名为 `status` 的字符串常量，有些旧版 Rust 守护进程会把 `configure status` 当作重载配置的命令。
请在切换前改名、更新引用，并让旧进程重载配置。[启动检查](INSTALL.md#startup-checks)会在每条连接上等到守护进程确认已限制权限后
才发送查询。预检时查询遭拒，切换就会中止。

新版守护进程收到 `configure status` 时只查询状态。要加载字符串常量 `status` 指定的文件，用 `birdc 'configure (status)'`。
文件名本身就是 `status` 时，用 `birdc 'configure "status"'`。

**5. 对比。** 等会话全部恢复后执行：

```sh
sh state.sh after && diff -ru before after
```

少了路由，这样查原因：

- `birdc show route 10.9.0.0/16 all` 精确查找该前缀，能看到 `not used: next hop 10.0.0.9 is not reachable in table master4`。
  加上 `for` 会跳过没有可用路由的前缀。`birdc show protocols all` 里有未使用的路由条数。
- `show route` 里的 `!` 表示内核拒收，`100-` 表示同一个 AS 有另一条路由的 MED 更好。
- 路由没被使用时，日志里默认不会有记录。在协议里写上 `debug { routes };` 之后会有 `b2.ipv4 > not used [next hop] 10.9.0.0/16`。
  内核拒收的记录是 `Netlink: ...`；第 5 条的情况，最后会出现 `Not connecting any more, waiting for the neighbor`；RIP 长密钥
  对应的是 `uses long keys in another way`。

**6. 退回。** 恢复备份的配置和程序。在使用 systemd 的主机上，`sudo bird2-rust off` 会切到发行版提供的 C 版 BIRD 2。
没有 systemd 时，先停掉所有使用该安装包的 BIRD 进程，再按[卸载说明](INSTALL.md#go-back)退回 C 版。
要退回 Rust 2.20，请重新安装先前保存的 2.20 安装包。正常切换时，运行中的服务通过检查后才会删除上一个 Rust 版本的临时副本。

使用 systemd 时，如果保留的旧 Rust 程序（`previous`）不支持 `--check-start`，自动回退、执行 `off` 和卸载都需要新程序复核。
旧程序支持 `--check-start` 但不支持 `--check-unit` 时，以下情况也需要新程序复核。

- 切换时还有其他实例继续运行。
- 启动前的检查命令用了 `-D`、与主命令读取的文件不同，或旧程序无法核实这条命令。
- 主命令用了 `-D`，又用 `-u` 切换用户。

这时执行 `off` 或卸载要求新旧 Rust 程序和 C 程序都接受配置。请先处理不兼容的选项，核对[服务状态](INSTALL.md#if-a-switch-is-incomplete)后再重试。

有些旧检查器虽然接受 `--check-unit`，仍可能漏掉 `ExecStartPre` 和主命令之间的文件冲突。
只要还保留着回退用的 `previous`，即使当前选了其他版本，执行 `off` 或卸载时仍可能用它检查。
操作前请核对每条前置命令的 `-D` 文件，
确保它与 PID 文件、MRT 文件、定长日志和轮转日志的当前及备份文件分开。

## 全部改动

逐条列表（改动、RFC 章节、选项）在英文版的 [All changes](MIGRATION.md#all-changes)，由 `upstream/bird5.toml` 自动生成，每条改动对应的源文件和
测试也写在那个文件里。各部分的内容大致如下：

| 部分 | 主要内容 |
|---|---|
| [BGP：报文和路由](RFC.md#bgp-messages-and-routes) | 不可用的路由不再通告、MED 比较、AS 0、community、flowspec 验证、多层标签、Prefix-SID |
| [BGP：会话](RFC.md#bgp-sessions) | 模板中的邻居地址、graceful restart、重连间隔、通知报文、send hold timer、RPKI 变化 |
| [BGP：下一跳](RFC.md#bgp-next-hops)、[l3vpn](RFC.md#protocol-l3vpn)、[evpn](RFC.md#protocol-evpn) | VPN 路由的下一跳和标签、失效路由排在最后、MAC 迁移序号 |
| [路由核心：下一跳](RFC.md#core-next-hops)、[static 和 direct](RFC.md#protocols-static-and-direct) | 经过管道的递归下一跳、过滤器设置的下一跳、多张 IGP 表、链路状态 |
| [路由核心：重载配置](RFC.md#core-reconfiguration) | 确认期限、撤销和 SIGHUP |
| [OSPF：数据库和路由](RFC.md#protocol-ospf-database-and-routes)、[接口](RFC.md#protocol-ospf-configuration-interfaces-and-neighbors) | NSSA、汇总网段、转发地址、边界路由器、RFC 1583、opaque LSA |
| [Babel](RFC.md#protocol-babel) | 选路防抖、水平分割、链路检测、报文间隔、出错的 TLV |
| [RIP](RFC.md#protocol-rip) | 认证、demand circuit、无效的度量值和前缀 |
| [BFD](RFC.md#bfd-sessions) | 邻居重启、参数协商、demand 模式、TTL |
| [RPKI](RFC.md#protocol-rpki) | 缓存服务器的会话、记录发布时机、备用服务器 |
| [MPLS](RFC.md#mpls)、[带标签的下一跳](RFC.md#ospf-and-rip-exported-routes) | 16 层标签、重启后的标签、权重和 MTU、内核设置 |
| [aggregator](RFC.md#protocol-aggregator)、[过滤器](RFC.md#filters) | ATOMIC_AGGREGATE 和 AGGREGATOR、源 AS 校验、按接收会话验证 ASPA、常量超出范围时警告 |
