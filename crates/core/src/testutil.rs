//! Support for unit tests of the core, which cannot use real protocols.

use crate::channel::*;
use crate::conf::ProtoConfig;
use crate::evloop::EventId;
use crate::filter::FilterRef;
use crate::proto::*;
use crate::table::{RaMode, TableConfig, TableId, TableOpts};
use crate::Core;
use bird_lib::{Btime, NetType};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

/// Class of a protocol which does nothing.
pub(crate) static DUMMY: ProtoClass = DUMMY_CLASS;
/// For classes of other tests, which change some of its fields.
pub(crate) const DUMMY_CLASS: ProtoClass = ProtoClass {
    name: "Dummy",
    template: "dummy",
    id: ProtoClassId::Static,
    preference: 100,
    channel_mask: &NetType::ALL,
    start_keywords: &["dummy"],
    attrs: &[],
    parse_start: |_, _, _| Ok(()),
    parse_item: |_, _| Ok(false),
    postconfig: |_, _| Ok(()),
    init: |_, _, _| unreachable!("the dummy protocol has no instances"),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// Configuration of a table with default options.
pub(crate) fn table_config(name: &str, addr_type: NetType, change: impl FnOnce(&mut TableOpts)) -> Rc<TableConfig> {
    let mut opts = TableOpts {
        gc_threshold: 1000,
        gc_period: Btime::secs(600),
        debug: 0,
        sorted: false,
        internal: false,
        trie_used: false,
        trie_needed: false,
        min_settle_time: Btime::secs(1),
        max_settle_time: Btime::secs(20),
    };
    change(&mut opts);
    Rc::new(TableConfig {
        name: name.into(),
        addr_type,
        opts: RefCell::new(opts),
        table: Cell::new(TableId::NONE),
        krt_attached: RefCell::default(),
    })
}

/// Add a running instance without a configuration file.
pub(crate) fn add_proto(
    core: &mut Core,
    class: &'static ProtoClass,
    name: &str,
    inst: impl FnOnce(ProtoId) -> Box<dyn Proto>,
) -> ProtoId {
    let cf = Rc::new(ProtoConfig {
        class,
        name: name.into(),
        dsc: None,
        is_template: false,
        net_type: None,
        disabled: false,
        vrf: None,
        vrf_set: false,
        debug: 0,
        mrtdump: 0,
        router_id: 0,
        hostname: None,
        channels: vec![],
        ls_areas: None,
        parent: None,
        proto: Cell::new(ProtoId::NONE),
        spec: Box::new(()),
    });
    let pid = core.protos.insert(ProtoSlot {
        id: ProtoId::NONE,
        class,
        name: name.into(),
        cf,
        cf_new: None,
        inst: None,
        channels: vec![],
        main_channel: None,
        main_source: None,
        src_info: None,
        vrf: None,
        vrf_set: false,
        mpls_channel: None,
        mpls_map: None,
        debug: 0,
        mrtdump: 0,
        own_as: OwnAs::default(),
        checks_link: true,
        active_channels: 0,
        net_type: None,
        wants: Wants::all(),
        uses_others: false,
        own_calls: 0,
        any_order: false,
        just_listens: false,
        rejects_own: false,
        disabled: false,
        state: PState::Up,
        active: true,
        do_start: false,
        do_stop: false,
        reconfiguring: false,
        is_restarting: false,
        gr_recovery: false,
        down_sched: None,
        down_code: DownCode::None,
        last_state_change: Btime(0),
        last_state_announced: None,
        obstacle: Default::default(),
        message: None,
        event: EventId::NONE,
    });
    core.protos[pid].id = pid;
    core.protos[pid].inst = Some(inst(pid));
    core.proto_order.push(pid);
    pid
}

/// Add a channel in the state `Up`, connected to the table, whose export has
/// not been started.
pub(crate) fn add_channel(core: &mut Core, pid: ProtoId, t: TableId, ra_mode: RaMode) -> ChannelId {
    let net_type = core.tables[t].addr_type;
    let cf = Rc::new(ChannelConfig {
        name: net_type.label().into(),
        net_type,
        table: Some(core.tables[t].config.clone()),
        in_filter: FilterRef::Accept,
        out_filter: FilterRef::Accept,
        rx_limit: Limit::default(),
        in_limit: Limit::default(),
        out_limit: Limit::default(),
        ra_mode,
        preference: 100,
        debug: 0,
        merge_limit: 0,
        in_keep_filtered: false,
        rpki_reload: false,
        rpki_interval: Btime::ZERO,
        bmp_hack: false,
        copy: false,
        damping: None,
        spec: None,
    });
    let ch = core.channels.insert(Channel {
        name: cf.name.clone(),
        proto: pid,
        table: t,
        in_filter: FilterRef::Accept,
        out_filter: FilterRef::Accept,
        export_map: Default::default(),
        rx_limit: Limit::default(),
        in_limit: Limit::default(),
        out_limit: Limit::default(),
        stats: Default::default(),
        refeed_count: 0,
        net_type,
        ra_mode,
        preference: 100,
        debug: 0,
        merge_limit: 16,
        in_keep_filtered: false,
        disabled: false,
        stale: false,
        state: ChState::Up,
        export_state: ExportState::Down,
        refeeding: false,
        reloadable: false,
        compares: false,
        gr_lock: false,
        gr_wait: false,
        last_state_change: Btime(0),
        in_table: None,
        in_table_lacks: false,
        in_table_is_late: false,
        in_table_kept: 0,
        out_table: None,
        reload_pending: false,
        refeed_pending: false,
        rpki_reload: false,
        bmp_hack: false,
        export_wait: false,
        feed_paused: false,
        damping: None,
        feed_event: EventId::NONE,
        feed_active: None,
        reload_event: EventId::NONE,
        reload_active: None,
        rt: Default::default(),
        mpls: None,
        roa_subscriptions: vec![],
        roa_delays: Default::default(),
        cf,
    });
    core.protos[pid].channels.push(ch);
    core.protos[pid].main_channel.get_or_insert(ch);
    core.tables[t].channels.push(ch);
    core.rt_lock_table(t);
    ch
}

/// New directory for files of a test, removed when the thread of the test ends.
pub(crate) fn temp_dir(name: &str) -> PathBuf {
    struct Dirs(Vec<PathBuf>);
    impl Drop for Dirs {
        fn drop(&mut self) {
            for d in &self.0 {
                let _ = std::fs::remove_dir_all(d);
            }
        }
    }
    thread_local! {
        static DIRS: RefCell<Dirs> = const { RefCell::new(Dirs(Vec::new())) };
    }
    let dir = std::env::temp_dir().join(format!("bird-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    DIRS.with_borrow_mut(|d| d.0.push(dir.clone()));
    dir
}
