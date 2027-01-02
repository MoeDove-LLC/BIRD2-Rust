# 从 BIRD 2 或 main 换到 bird5

English: [MIGRATION.md](MIGRATION.md)

BIRD 2 和 `main`（BIRD Rust 2.20）有些地方不符合 RFC，`bird5`（BIRD Rust 5.0）改成按 RFC 来。大多数改动只是修正，平时感觉不到。
这里只讲可能影响现网的：原来好好的网络，换过来之后可能少路由、断会话，或者流量换路径。每处改动的说明在
[RFC.md](RFC.md)（英文），文末有[概览](#全部改动)。

`bird5` 还没有正式发布，编译方法见 [README.zh-CN.md](../README.zh-CN.md)。

## 什么不变

- **配置文件**：BIRD 2.20.1 和 `main` 能读的配置都能读，测试里拿大约 1500 份配置和原版逐一对照过。例外只有三种：`aggregator`
  没写 `merge by`、`perf` 没写 channel（这两种原版会直接崩溃），以及 EVPN 的 VLAN 范围在标签 4294967295 处重叠。有些配置会多出几条警告。
- **程序和路径**：`bird`、`birdc`、`birdcl` 的命令行参数不变。安装包只替换 `bird2` 的这三个程序，服务、用户和 `/etc/bird`
  都不动，见 [INSTALL.md](INSTALL.md)。
- **命令**：BIRD 2 的命令都在。有些输出会多几行，例如路由下面的 `not used: ...`；版本号是 `5.0.0`，有脚本检查版本的要留意。
- **邻居**：对端继续用 BIRD 2、`main` 或其他软件都可以。下面第 1 到 19 条都和 BIRD 2.20.1 的邻居实际对接测试过。

从 BIRD 2 换过来，还会一并得到 `main` 的各种修正，见 [DIFFERENCES.md](DIFFERENCES.md)。

## 切换之前要看的

影响面大的排在前面。**检查**里的命令在 BIRD 2 上就能用；**退回**是恢复旧行为的选项，写在哪里见[下一节](#全部保持旧行为)。

**1. 静态路由和直连路由要求链路正常。** `static`、`direct` 的路由，出接口没有载波就会撤销，BGP 也随之撤销，
比如网线拔了，或者网桥的所有端口都没有链路。以前要等接口被 down 掉才撤。\
检查：`birdc show interfaces`，找 `AdminUp LinkDown` 的接口。退回：`check link off;`

**2. 下一跳不可达的 BGP 路由不再使用。** 以前这种路由会以 `unreachable` 写进内核，还照样通告给邻居。现在邻居收不到，流量会改走
掩码更短的路由（如果有）。重点看这几种情况：

- 路由反射器、路由收集器没跑 IGP，不知道下一跳怎么走：这些路由一条都不会发出去；
- **黑洞路由的下一跳指向一条 `unreachable` 静态路由：黑洞会失效**，见下文；
- 用过滤器设置了 `gw` 或 `ifname` 的路由：对应接口不存在或没有链路时，路由不生效。

检查：`birdc 'show route where source = RTS_BGP && dest = RTD_UNREACHABLE'`。退回：`allow unresolved next hop;`，但对最后一种情况
不起作用：在该协议里写 `check link off;` 可以不管链路状态，接口不存在时则没有办法。

**用来抵御攻击的黑洞，切换之前要先改配置**，如果是这样做的：由一台路由器通告被攻击的地址，下一跳写成 192.0.2.254 之类的
专用地址，其他路由器都在 `static` 协议里配了 `route 192.0.2.254/32 unreachable;`。BIRD 2 会丢弃这些流量；`bird5` 不把这种路由
当成可达的下一跳，黑洞路由不生效，攻击流量会按掩码更短的路由继续送到被攻击的地址。日志里没有报错，只有 `show route` 会写出
这条路由为什么没有使用，`show protocols all` 会统计这类路由的数量。改用 `blackhole`：

```bird
protocol static {
        ipv4;
        route 192.0.2.254/32 blackhole;         # 原来是 unreachable
}
```

BIRD 2 和 `main` 遇到这种写法同样会丢弃流量，所以可以提前逐台修改。改了之后，发送方不再收到 ICMP 消息；想保留的话可以用
`prohibit`，同样有效。\
检查：上面的命令只能找到当前正在生效的黑洞。下面这条会列出主表里所有的 `unreachable` 静态路由，请看其中有没有黑洞的下一跳；
BGP 另外配了 `igp table` 的，加上 `table 表名` 逐张表再查一遍：

    birdc 'show route where source = RTS_STATIC && dest = RTD_UNREACHABLE'

**3. 内核拒收的路由，BGP 不再通告**，例如 `krt_prefsrc` 不是本机地址。如果只是别的程序已经装了同样的路由（日志里是
`File exists`），不算拒收。\
检查：`birdc show route | grep ' ! '`。退回：`allow uninstalled routes;`

**4. 按 MED 选出的路由可能不同。** `deterministic med` 默认打开。同一个网段从某个邻居 AS 收到多条 MED 不同的路由，同时又从别的 AS
收到路由时才有影响。同一个 AS 里的路由器，这个选项应当一致。\
检查：`birdc 'show route where defined(bgp_med)'`，或者先在 BIRD 2 上打开 `deterministic med on;` 试试。退回：`deterministic med off;`

**5. 对端关掉的会话，恢复得更慢。** 收到对端的 Cease（关闭、删除、拒绝）之后，重连间隔从 5 秒逐步拉长到 5 分钟，大约三天后不再主动连。
对端自己来连，会话马上就能恢复；但如果对端配了 `passive`，或者在防火墙后面，可能要在本机执行 `birdc restart 会话名`。
如果一端要求的能力（capability）另一端没有，本机就不再主动重连。\
检查：有没有从不主动连接的邻居。退回：`refusal damping off;`

**6. 邻居失联后，它的路由撤得更早。** 有的邻居启用了 long-lived graceful restart，要求会话断开后把路由再保留很久。现在只有本机
配置了才会照做；没有配置时，内部邻居用这种方式保留下来的路由也不会再发给本机。另外，邻居恢复之后，没有重新通告的旧路由
过 3 到 6 分钟就清除，不管它有没有表示已经发完。\
检查：`birdc show protocols all | grep 'LL stale time'`。退回：`long lived graceful restart aware; hold timer graceful;
graceful restart stale time 0;`

**7. RPKI 数据一变就生效**，变成 invalid 的路由会马上消失，不用等 reload。为此，导入过滤器用了 `roa_check` 或 `aspa_check` 的
channel 会保存收到的全部路由，实测 20 万条多占 15 MB。\
检查：在配置里搜这两个词。退回：`import table off;`

**8. 路由服务器会转发带 NO_EXPORT、NO_ADVERTISE 的路由**，从一个 `rs client` 发给其他 `rs client`。\
检查：`birdc 'show route where (65535, 65281) ~ bgp_community || (65535, 65282) ~ bgp_community'`。退回：`interpret communities;`

**9. OSPFv2 默认兼容 RFC 1583**，BIRD 2 和 `main` 默认不兼容。在多区域网络里，去往发布外部路由的路由器时只比较开销，不再先看路径属于
哪个区域。全网设置必须一致，否则可能成环。\
检查：`birdc show ospf`，看 `RFC1583 compatibility` 一行。退回：`rfc1583compat no;`

**10. OSPF 边界路由器会丢弃发往汇总网段空闲部分的流量。** `networks`、`external` 里的每个网段都会在内核里装一条 unreachable 路由。
如果网段里有一部分其实在别处，以前靠默认路由才走得通，现在就不通了。如果 BGP、RIP 这类优先级较低的协议也有这个网段本身的路由，
它会输给这条 unreachable 路由，也不再对外通告。\
检查：在配置里搜 `networks` 和 `external`。退回：`discard routes no;`

**11. NSSA 里的路由变多**：其他区域的网段、下一跳在本区域内的外部路由都会进来，默认路由也从 3 类 LSA 变成 7 类 LSA。如果还有别的边界
路由器在跑 BIRD 2，区域内的路由器只会用它发的默认路由。原来就开着 `summary` 的，边界路由器不再采用区域内路由器发布的默认路由：
**如果互联网出口在 NSSA 里面，全网都会失去默认路由。** 除非这条默认路由的度量比边界路由器自己的（类型 1，开销 1000）更好。\
检查：在配置里搜 `nssa`。退回：`summary no; import external no;`；原来就开着 `summary` 的，用 `default nssa no;`

**12. 外部路由的下一跳落在 stub 区域或 NSSA 里时，连接该区域的 OSPF 边界路由器不再使用这条路由。** 会遇到的情况是：两台边界路由器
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

**16. 外部邻居发来的 flowspec 要经过验证。** 只有目的网段的最优路由也来自同一个邻居，规则才有效；否则标为 `unreachable`，也不再往外发。\
检查：外部会话里的 `flow4`、`flow6`。退回：`validate off;`

**17. Babel 不再把路由发回它来的那条链路**，适用于 `wired` 类型（默认）的接口和点到点隧道。在 hub-spoke 组网里，
分支之间收不到彼此的报文，就会丢掉通往对方的路由。另外，有线链路最近三个 hello 丢了两个就判为中断；刚断过或刚变差过的路由恢复后，要等
10 到 40 秒才重新启用。\
检查：hub-spoke 组网和会丢包的链路。退回：`split horizon no;`、`limit 12;`、`metric smoothing 0;`

**18. RIP 的 HMAC 密钥比摘要长时，BIRD 2 和 `main` 会拒收我们的报文**（SHA-1 是 20 字节，SHA-256 是 32 字节，SHA-512 是
64 字节）。反过来，我们能收它们的。\
检查：有没有这么长的密码。退回：`authentication long keys whole;`

**19. VPN**：客户发来的路由如果带 NO_EXPORT 或 NO_ADVERTISE，不会再通告给其他 VRF 的客户。发出 VPN 路由时，下一跳改成本机地址，和写了
`next hop self` 一样。带多层标签的网段不会发给 BIRD 2，因为它没有办法声明自己支持。
带 SRv6 SID 的 VPN 路由，既不接收其他 AS 发来的，也不发给其他 AS。\
检查：`birdc 'show route table VPN表名 where (65535, 65281) ~ bgp_community'`。退回：和客户的会话里用
`interpret communities off;`，VPN channel 里用 `next hop keep;`、`multiple labels always;` 和 `prefix sid on;`

**20. 错误数据一律拒收**：AS_PATH 里有 AS 0 的 BGP 路由、度量值为 0 的 RIP 路由，以及某些旧设备在第一个 KEEPALIVE 之前就发来的 UPDATE。\
检查：`birdc 'show route where bgp_path ~ [= * 0 * =]'`。退回：只有最后一种可以，`allow missing keepalive;`

**21. 忽略外部邻居发来的起源验证状态**（RFC 8097），例如路由服务器替客户检查 RPKI 后附上的结果。过滤器里判断这个 community 的语句
不再匹配。\
检查：`birdc 'show route where bgp_ext_community ~ [(generic, 0x43000000, *)]'`。退回：`allow origin validation state;`，
写了它之后也会把这个状态发给该邻居

## 全部保持旧行为

如果想先换程序、再逐项改行为，可以从这份配置开始，它包含了恢复旧行为的全部选项。把这些行抄进自己的协议或模板；channel 和接口里的
选项，每个 channel、每个接口都要写。标了 `# new` 的，BIRD 2 不认识。

```bird complete
router id 192.0.2.1;

ipv4 table sums;
flow4 table flows;
vpn4 table vpntab;
mpls domain labels;
mpls table labels_table;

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
        allow origin validation state;          # new，同时也会发送
        ipv4 {
                import all; export all;
                import table off;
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
        mpls { table labels_table; };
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
        merge by { unset(bgp_atomic_aggr); bgp_origin = ORIGIN_IGP; accept; };
}
```

加上这些选项之后，我们拿转接路由器、路由服务器、带 NSSA 的 OSPF 边界路由器和 Babel 网状网里的一台路由器，与 BIRD 2.20.1 做了对比：
本机路由表、内核路由表和邻居收到的路由都相同。

之后每次去掉一行，用 `birdc configure timeout 300` 加载，按下文的方法对比，没问题再执行 `birdc configure confirm`。改动下面这些选项
会重启会话：`deterministic med`、`interpret communities`、`long lived graceful restart`、`send hold time`、`refusal damping`、
`allow local cluster id`、`allow origin validation state`、`import table`。改 `rfc1583compat` 会重启 OSPF，改 `check link` 会重启 `direct` 协议。

[改动表](MIGRATION.md#all-changes)里没有列出选项的，**都不能退回**。其中可能在网络里察觉到的有：

- BGP：AS 0 等错误数据（第 20 条）。带 OTC 的路由绝不会发给上游和对等方，从 `l3vpn` 来的也一样。从 `l3vpn` 来的路由，要么照
  community 处理，要么用 `interpret communities off` 全部忽略，没有别的选择。
- 下一跳：过滤器指定的接口不存在，或者路由经过管道绕回来、成了自己下一跳的路径，这样的路由不使用。
- RPKI：缓存服务器发完全部记录才生效；它换了会话，旧记录就全部清除。
- RIP：`demand circuit` 上的邻居没有应答，过了 `timeout time` 就算失联。把这个值调大，效果接近旧行为。
- OSPF：下一跳在 stub 区域里的外部路由（第 12 条）。转发地址只在别人能到达时才填，否则流量先到本机。几台边界路由器都能转换同一条 NSSA 路由时，只由一台通告。
- BFD 和 Babel：报文的时间间隔和内容。

## 操作步骤

**1. 保存现状。** 把下面的脚本存为 `state.sh`，以 root 身份执行 `sh state.sh before`：

```sh
ip route show table all proto bird | sort > $1.kernel4
ip -6 route show table all proto bird | sort > $1.kernel6
birdc show protocols | awk 'NR > 2 {print $1, $4, $6}' > $1.protocols
for p in $(birdc show protocols | awk '$2 == "BGP" {print $1}'); do
        birdc show route export $p | awk '/^[0-9a-f]/ {sub(/( mpls [0-9]+)? +[a-z]* *\[.*/, ""); print}' | sort > $1.export.$p
done
```

**2. 检查配置。** 新程序不用安装，直接运行 `./bird -p -c /etc/bird/bird.conf`。看一遍警告，再对照上面的清单决定怎么处理。很多新的默认值在
BIRD 2 上就能提前试：`check link on;`、`deterministic med on;`、`import table on;`、`long lived graceful restart off;`、
`rfc1583compat yes;`，以及 NSSA 里的 `summary; default nssa;`。

**3. 安排顺序。** 有多台路由器时，先换一台断了也不要紧的，观察一天。

- 多区域 OSPF：换第一台之前先写上 `rfc1583compat no;`，全部换完后再同时去掉。
- NSSA：区域的边界路由器没换完之前，保留 `summary no;`。
- 两台边界路由器在 stub 区域或 NSSA 里共用一个网段：两台同时换。
- 同一个 AS 里的 BGP：所有路由器的 `deterministic med` 设成一样。
- 路由反射器：先让每个客户端和同一 cluster 的所有反射器都建好会话，或者给每台反射器配不同的 cluster ID。
- RIP 用了长密钥：最后一台换完之前，保留 `authentication long keys whole;`。
- Babel：顺序随意。

**4. 换程序。** 会话会断一次。如果本机的 BGP 和 `kernel` 协议都配了 `graceful restart;`，邻居也支持（BIRD 默认支持），转发就不会中断：先执行
`birdc graceful restart`，旧进程会自己退出，再给新程序加上 `-R` 参数启动。从 BIRD 2.20.1 换到 `bird5`、再换回去，都这样测试过。

用安装包时，`bird2-rust on` 要求新旧两个程序都能读这份配置。所以标了 `# new` 的选项要等换完程序再加，然后执行 `birdc configure`；
也可以用 `bird2-rust on --force`，但它不做检查，出了问题也不会自动换回去。

**5. 对比。** 等会话全部恢复后执行：

```sh
sh state.sh after
for f in before.*; do diff $f after.${f#before.}; done
```

少了路由，这样查原因：

- `birdc show route for 10.9.0.0/16 all` 会显示 `not used: next hop 10.0.0.9 is not reachable in table master4`；
  `birdc show protocols all` 里有这类路由的条数：`Not used: 2 without a reachable next hop`。
- `show route` 里的 `!` 表示内核拒收，`100-` 表示同一个 AS 有另一条路由的 MED 更好。
- 路由没被使用时，日志里默认不会有记录。在协议里写上 `debug { routes };` 之后会有 `b2.ipv4 > not used [next hop] 10.9.0.0/16`。
  内核拒收的记录是 `Netlink: ...`；第 5 条的情况，最后会出现 `Not connecting any more, waiting for the neighbor`；RIP 长密钥
  对应的是 `uses long keys in another way`。

**6. 退回。** 用旧程序加旧配置启动即可。配置里只要有不认识的选项，BIRD 2 就无法启动，所以旧配置文件要留着。用安装包的，执行
`sudo bird2-rust off`。

## 全部改动

逐条列表（改动、RFC 章节、选项）在英文版的 [All changes](MIGRATION.md#all-changes)，由 `upstream/bird5.toml` 自动生成，每条改动对应的源文件和
测试也写在那个文件里。各部分的内容大致如下：

| 部分 | 主要内容 |
|---|---|
| [BGP：报文和路由](RFC.md#bgp-messages-and-routes) | 不可用的路由不再通告、MED 比较、AS 0、community、flowspec 验证、多层标签、Prefix-SID |
| [BGP：会话](RFC.md#bgp-sessions) | graceful restart、重连间隔、通知报文、send hold timer、RPKI 变化 |
| [BGP：下一跳](RFC.md#bgp-next-hops)、[l3vpn](RFC.md#protocol-l3vpn)、[evpn](RFC.md#protocol-evpn) | VPN 路由的下一跳和标签、失效路由排在最后、MAC 迁移序号 |
| [路由核心：下一跳](RFC.md#core-next-hops)、[static 和 direct](RFC.md#protocols-static-and-direct) | 经过管道的递归下一跳、过滤器设置的下一跳、多张 IGP 表、链路状态 |
| [OSPF：数据库和路由](RFC.md#protocol-ospf-database-and-routes)、[接口](RFC.md#protocol-ospf-configuration-interfaces-and-neighbors) | NSSA、汇总网段、转发地址、边界路由器、RFC 1583、opaque LSA |
| [Babel](RFC.md#protocol-babel) | 选路防抖、水平分割、链路检测、报文间隔、出错的 TLV |
| [RIP](RFC.md#protocol-rip) | 认证、demand circuit、无效的度量值和前缀 |
| [BFD](RFC.md#bfd-sessions) | 邻居重启、参数协商、demand 模式、TTL |
| [RPKI](RFC.md#protocol-rpki) | 缓存服务器的会话、同步完成后才生效、备用服务器 |
| [MPLS](RFC.md#mpls)、[带标签的下一跳](RFC.md#ospf-and-rip-exported-routes) | 16 层标签、重启后的标签、权重和 MTU、内核设置 |
| [aggregator](RFC.md#protocol-aggregator)、[过滤器](RFC.md#filters) | ATOMIC_AGGREGATE 和 AGGREGATOR、源 AS 校验、常量超出范围时警告 |
