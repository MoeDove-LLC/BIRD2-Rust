# Architecture

This is a rewrite of the BIRD routing daemon in Rust. It reads the same
configuration files, speaks the same control protocol and is meant to replace
the original binaries `bird`, `birdc` and `birdcl`. The version it corresponds to is
in `upstream/ledger.txt`; `docs/MAINTAINING.md` says how to follow new ones.

## Crates

| Crate | Content | Origin in BIRD |
|---|---|---|
| `crates/lib` (`bird-lib`) | addresses, networks, time, checksums, MACs | `lib/` |
| `crates/sys` (`bird-sys`) | system call wrappers and low-level OS interfaces | `sysdep/` |
| `crates/core` (`bird-core`) | event loop, configuration, filters, tables, channels, CLI | `nest/`, `conf/`, `filter/`, `sysdep/unix/{io,log}.c` |
| `crates/proto/*` | one crate for each protocol, and libraries used by several of them (`vpn`, `te`) | `proto/` |
| `crates/bird` | the daemon: options, signals, registration of protocols | `sysdep/unix/main.c` |
| `crates/client` | `birdc` and `birdcl` | `client/` |
| `crates/testkit` | for tests only: a daemon in a test with simulated interfaces, and networks of them | |

Programs start without the runtime of Rust (`bird_sys::program!`) and contain the unwinder of
GCC, which costs less than what they do for one command. `.cargo/config.toml` belongs to the
sources: it tells the allocator not to look for its options in the environment.

Protocols depend on `bird-core` only. When one protocol needs another, it goes
through an interface in the core: the BFD request registry (`core::bfd`), the
message bus (`core::bus`), the database of link states (`core::linkstate`) or route
attributes. BMP, MRT, EVPN and L3VPN are an exception: they depend on the BGP crate, whose encoders
and decoders they use. BGP does not know them and reports sessions, messages and states by functions of
`core::bgpwatch`, which also writes the file of the option `mrtdump`.

Label switched paths (LDP, RSVP-TE, segment routing), which the original does not have, are
designed in [LABELS.md](LABELS.md). Their protocols follow the routes of an IGP by a second channel and
import paths by the first one (`core::paths`), and take labels directly from the domain (`core::mpls`). What they
have in common is in `core::paths`: channels, tables and labels (`paths::tables`), and addresses of this router (`paths::own`). In
`crates/proto/ldp`, `crates/proto/rsvp` and `crates/proto/sr`, everything about the protocol is in state machines without
sockets and tables; the heads of their `lib.rs` say how the rest drives them. RSVP writes the IP headers of its messages itself and
gets messages for other routers by the option router alert: see `SkFlags::HDRINCL` and `ROUTER_ALERT` in `bird-sys`.
Segment routing knows its IGP only by `core::linkstate`: records come from there, and what OSPF shall announce goes there. OSPF
marks its configuration by the areas which it publishes (`ProtoConfig::ls_areas`), and the option `igp` finds it (`core::conf::IgpName`).

## The core object

All state is in one `Core`, owned by the main thread and passed as
`&mut Core`. Tables, channels, protocols, sockets, timers and events live in
arenas and are referenced by `Copy` identifiers. A stale identifier is detected.

A protocol instance is a `Box<dyn Proto>` in its `ProtoSlot`. While one of its
hooks runs, the instance is taken out of the slot, so the hook has both
`&mut self` and `&mut Core`. The shared fields (state, channels, name, debug
flags) stay in the slot.

### Rules for hooks

1. **The core never calls back the running instance.** Calls such as `rte_update`,
   `proto_notify_state`, `channel_set_state`, `neigh_find` or `sk_send` may be
   used from any hook. Their consequences (route announcements, neighbor,
   interface and channel notifications, socket errors) go to the queue
   `Core::deferred`, which is drained in order after the hook returns. What an
   item of the queue causes is processed before the next item, as if the calls
   were nested. Changes of one table are nevertheless always announced in the
   order in which they were made, and calls postponed by a hook for its own protocol
   are not overtaken by later notifications.

   There is one shortcut, which makes the usual path of a route as cheap as in C:
   `rte_update` calls `rt_notify` of *other* protocols at once when the queue is
   empty and none of them is running. Do not hold a borrow of a shared `RefCell`
   over `rte_update`, and do not expect that other tables are still the same
   after it. A protocol whose `rt_notify` needs instances of others, like `bmp`,
   sets `ProtoSlot::uses_others` and is told about changes from the queue only.
2. The queue is empty at the start of every timer, event and socket hook. A
   sequence of calls from one hook is therefore seen by others in the same order.
3. An import changes the table at once. Reading the table right after
   `rte_update` gives the new state, but channels have not heard about it yet.
   `rt_notify` gets the routes as they were at the time of the change. A hook
   which announces many routes calls `Core::run_announcements` from time to
   time, otherwise all of the changes are in memory at once.
   A protocol whose routes go to a table from which it exports, such as `rip` and
   `babel`, would put every announcement of its own routes to the queue. It collects
   changes instead and passes them by `Core::rte_update_after_hook`, when no hook is
   running. `Core::rte_update_later` is for many routes given one by one: they go through
   the table in small groups.
4. State which C code expected to change *during* `rte_update` (a protocol's own
   `rt_notify` called from inside) changes only after the hook returns.
5. `proto_notify_state(Down)` does not free anything immediately. Timers, events,
   sockets, locks, BFD requests and subscriptions of the protocol are freed from
   the queue after the hook returns. `cleanup` runs later, when all channels are
   flushed, and finds none of them.
6. Hooks of a class which work with routes (`RteHooks`) have no instance.
   What they need from the instance is published in `RteSrc::info`.
7. Never call `Core::run_deferred` or `with_proto` for the own protocol from a
   hook. The latter panics.

### Life cycle of a protocol

`init` creates channels (`proto_add_channel`) and may say what the protocol wants
to hear about (`ProtoSlot::wants`) and which channels can reload their routes
(`Channel::reloadable`). A change of an import filter restarts a protocol whose
channel is not reloadable.

`start` returns `Start` or `Up`. A protocol which announces routes in `start`
calls `proto_notify_state(Up)` first, as updates are ignored by channels which are
not up. `shutdown` returns `Stop` or `Down`, or it reports `Down` later.

`reconfigure` compares the new configuration with the old one, passes channels to
`proto_configure_channels` and returns `false` when a restart is needed. Adding
or removing a channel and another table of a channel always need one.

Order of notifications: an interface going down is reported to neighbors first,
then its addresses, then the interface itself. The order is opposite when it
comes up.

Pipe loops: every announcement carries the list of tables it came from through
pipes. A pipe does not return it to any of them (`Pipe loop detected`) and removes the
previous version of the route, which may be there. A route
which gets to a table by two ways is refused with `Pipe collision detected`. The
refused one is tried again when routes of a channel are flushed from the table.

## Routes

`Rte` is a small value: shared attributes `Rc<Rta>`, source `Rc<RteSrc>`,
channel, table-specific `id` and flags. The network is passed separately.
Attribute blocks in tables are interned, so equality is pointer equality.
Extended attributes are a sorted vector; a modification copies the block
(`Rte::attrs_mut`).

Invalid routes (`FILTERED`, `DAMPED`, `UNRESOLVED`) are kept behind valid ones. They are never
the best route and never announced. Just a channel with `ChannelRt::hears_unresolved` is told about
routes which wait for their next hop, as BMP reports what was received.

The way to a recursive next hop is a `HostEntry`, which belongs to the table where it is looked for
and knows the table whose routes depend on it. When it is looked for in several tables, there is
an entry in each of them, linked in this order, and `HostEntry::resolved` is the first one with a
way. Pipes keep the entry in copies of routes, so the resolver can follow the way from one table to
another and leave out routes which lead to their own next hop.

After a change, a walk through the dependent table tells routes about it. It passes over those whose
entries have not changed since the walk before (`Core::rt_note_way` numbers the changes). Attributes made from
an entry therefore have to get to the table at once, or later by `rte_updated_attrs`.

For `gateway indirect` (`core::egress`), one more entry in front of these stands for the label of the
address. Its way is always the interface `lo` with this label, so nothing changes in routes when
the path moves, except for the metric. The label route is an ordinary recursive route in the MPLS table,
imported by the channel of protocol `indirect`. It is announced before routes which use it, and a
label is given up only when no table is waiting for an update of its next hops, as a route can have
the label from another recursive one.

Next hops which no protocol watches, such as those set by filters, are marked (`WATCHED`), and the
table examines them after changes of their interfaces (`table::watched`).

A network with its best route takes one line of the processor cache (`Net`). A few other
routes are linked, many of them are in an array (`table::Routes`). A test of sizes watches it:
routes need a third of the memory of a daemon with a full table. That is why a route has
the short forms `ShortId` of its channel and `ShortTime` of its last change; use
`Rte::sender` and `Rte::lastmod`. Large kinds of `NetAddr` are behind a pointer.

Unused memory goes back to the system in two ways: the allocator returns free pages after
10 ms (`bird_sys::alloc`), and the event loop asks for the rest 100 ms after larger work
(`evloop::Trim`). Prefer blocks which stay where they are to arrays which grow: old copies of
arrays add to the peak.

### Announcements and channels

- Changes of a table are numbered. A channel hears about a change if and only if
  its export was running when the change was made. The number of the last
  change before the start of the export is stored by `rt_export_started`.
- A network is fed only when no announcement of its table is waiting. The feed
  drains the queue itself when its own consequences change the table.
- A kernel protocol reports networks whose routes the kernel has refused to the table
  (`table::refused`). Channels with `ChannelRt::needs_installed`, those of BGP, do not get
  them until they are installed.
- The export map holds identifiers of routes. An identifier of a removed
  route is reused only after all announcements of the table were processed.
- Hooks `start`, `shutdown` and `reconfigure` of a protocol should run with an empty
  queue, so the core does not call them directly from other hooks. Otherwise a
  protocol which cleans up in `shutdown`, like `kernel`, would miss removals of
  routes which it has exported.
- Hooks which run from an announcement and read the table can see a newer state
  than the announced one. `Announce::routes` is the state at the time of the change.
- Channels of the modes `Accepted` and `Merged` need all routes of a changed network. They
  are copied just when something could change them before they are read: when the
  announcement waits, or before a call of a protocol which may import routes in
  `rt_notify`. A protocol which never does it sets `ProtoSlot::just_listens`.
- A change of a route which was not the best one of its network needs one comparison with
  the best one (`store_beside_best`), and a new version of a route gets the place of the old
  one. A class which selects the best route in groups (`Recalculate`) is
  asked whether the change needs them. BGP does so for MED when a network has routes of
  more neighboring ASs and different values in one of them, which it knows from flags of
  the network kept in its first route (`Rte::NET_FLAGS`), and when the changed route has been
  or gets better than others of its group.

- A table of VPN routes is read by all VRFs, of which there may be hundreds, and each of them
  wants a few routes. A protocol which imports by route targets passes them to
  `Core::channel_want_targets`. When the channel has been fed, it is told just about changes of
  routes with these targets, which are found by an index (`table::targets`). Others are counted
  once for the table and added to statistics of channels before the list of channels changes or
  when somebody looks (`Core::channel_stats`). `Proto::is_unwanted` tells before the feed
  copies a route that it would be refused, and `Proto::prefetch` lets a protocol load its own
  data for changes which are announced together.

### Filters

The parser compiles filters directly to a sequence of instructions
(`core::filter::code`), there is no syntax tree. Arguments of an instruction are
constants, attributes of the route or slots, which are numbered places for variables
and intermediate results. Methods and operators are functions in one table
(`filter::methods`), so a new one of the original is usually one line there. Sets are
sorted arrays of intervals, sets of prefixes tries.

### Transmission of BGP

A channel has a queue of changes (`txqueue`). Networks with equal attributes share a
bucket and are sent in one message. While a bucket waits, it is found again by the
attributes of the route in the table, so the attributes to be sent are not made for each
network. Everything they depend on besides the route is compared before that
(`export::Origins`): who uses something new there has to extend it.

The export table keeps the result of the export filter. After the export limit
accepts a route, `Proto::export_table_attr` can add a private attribute to the
table copy. BGP uses this for channels that check the subnet of an IPv6 next
hop. When needed, it records the next hop from the queue candidate and the
changes to AIGP and Prefix-SID. BMP can then read the old result while a subnet
or configuration change is still being fed to the channel.

Walks through a table visit networks in the order of the original, which is given by
hashes. When all who hear about it have `ProtoSlot::any_order`, as BGP has, they go in
the order of insertion: networks which came in one message are together there, so they are
sent in one message again. It is quicker too. Pipes and VRFs pass the order to another table, so
all who hear about it there, and limits, which accept the first routes, are taken into account
(`Core::takes_any_order`).

### Netlink

`core::krt` has three sockets for all protocols: for requests, for dumps and for
notifications.

- Requests for routes and entries of bridges wait for others (`Core::krt_request_later`) and
  are sent together, at the latest at the end of the iteration of the main loop. Whoever wants
  to know their results calls `Core::krt_flush` before.
- We do not hear about our own changes, as a filter of the socket drops notifications about
  them. Those about routes go only to the protocol of their table.
- Routes with labels of egress routers refer to next hop objects (`core::krt::objects`). An object must not be
  removed before its last route, and nobody counts routes, so it is removed when scans of all tables have not seen it.
- Several notifications are received by one call. When one of them has consequences, the
  others wait until these are handled.
- What the kernel can do with labels depends on its module and its settings. Protocol `kernel` finds that out before
  any protocol starts (`core::mpls::setup`), and makes just such label routes.

## Configuration

The lexer reads large files in pieces, which end with a line. The grammar is a recursive
descent parser. A protocol class provides
`parse_start`, `parse_item` and `postconfig`. Identifiers are resolved when
parsed. A user-defined name can hide a keyword. Complete `configure` subcommands
take precedence over file expressions. Parentheses select the expression explicitly.
`Parser::check_at_end` checks references to protocols defined later.

A parser builds a candidate with read-only access to `Core`. Protocol parsers record
interface names and other declarations in the candidate. Custom attribute numbers
stay local to the candidate until publication. A `configure check` can inspect file
metadata without opening the outputs.

Use `Core::custom_attrs()` to inspect published definitions in code order. It
returns `&[Rc<CustomAttr>]`. The registry itself is private. An embedder can
call `Core::custom_attr` to register a definition immediately. The parser
reserves codes in its candidate. Once a candidate has used published
definitions, their numbers belong to that registry. Parse a fresh candidate for
another core. Publication checks for intervening registrations before it binds
the candidate.

A protocol that holds its own `IfaceRef` values lists them in
`Proto::visit_ifaces`. The core already visits the common VRF option. A device
scan during startup may fill in missing interfaces. The core can then refresh
bindings that no active instance uses without changing a running instance's
view of its interface.

A queued change retains the parsed configuration. For a soft reload the core checks
the required inputs against the current instances and table bindings on admission
and again at the front of the queue. It prepares the outputs immediately before
publication. The new configuration, shared by `Rc`, can be active while old instances
are still stopping. An undo uses the previous configuration and checks the resources
needed to apply it.

`SysdepHooks::daemon()` opts into managing the process logger, control listeners
and event loop limits. Embedded cores leave these alone by default. The `commit`
hook observes bound tables and filters before protocols switch. On cold startup,
an automatic router ID may still depend on the first device scan.

Enable `Params::signals` on only one core in the process. It owns the pending
signal requests independently of the system hooks. Even a direct call to confirm
or undo a timed change can consume a pending reload before the event loop runs.

## Threads

Everything runs in the main thread except:
- BFD, whose sessions have a loop of their own and exchange messages with the main
  thread, so a busy main loop does not break sessions,
- helper threads for blocking name resolution and the SSH and TLS transports of RPKI.
- the watchdog, when it is configured, and the thread finding a remote log server.

Other threads never touch `Core`. They send messages through a `Mailbox<T>`
created by `Core::mailbox_new`; its hook runs in the main thread as any other
hook. `Core::resolve_hostname` is built on it. Threads with their own sockets use
`bird_sys::sock` and `bird_sys::poll` directly. Logging works from all threads.

## Conventions

- Text visible to users (log messages, CLI replies and their codes, error
  messages of the parser) equals the original, including spelling.
- Doc comments name the C function in parentheses and backticks where it helps
  comparison. `tools/upstream.py check` uses these names.
- Received data are parsed only through bounds-checked readers. A malformed
  packet must never panic.
- The daemon, clients, core, testkit and protocol crates forbid `unsafe` code.
  `bird-sys` uses `unsafe` for OS interfaces. `bird-lib` uses it for list storage,
  packed values, x86-64 prefetching and libc time functions.
- Differences from the original are recorded in `docs/DIFFERENCES.md`.

## Known gaps which stay as in C

These are not differences, so they are not in `DIFFERENCES.md`:

- `threads` is accepted and has no effect.
- A changed set of channels restarts a protocol.
- `show route export` tells what would be exported by the present filters; `show route
  exported` tells what has been exported.
- When a hit export limit gets space because exported routes are gone, refused routes come
  with the next `configure` or `reload out`.
- Protocol `kernel`: routes of the type `throw` are ignored, flow specifications and SRv6
  are not supported, and one kernel table cannot be used for `ipv6` and `ipv6 sadr`.
- There is no multicast database of bridges, no VRF as an object with a table of its own and no
  output of commands for machines.
- Static routes cannot be changed by commands, and a pipe connects just two tables.
