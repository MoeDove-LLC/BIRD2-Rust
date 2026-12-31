//! Interfaces and their state machine (`iface.c`). Virtual links are interfaces
//! too, see [`vlink`].

mod reconfigure;
mod show;
mod vlink;

use crate::flap::IfaceFlaps;
use crate::config::{AuthType, IfaceType, OspfIfaceConfig, TtlSecurity, MAX_PKT_SIZE, MIN_PKT_SIZE};
use crate::hello::HelloKind;
use crate::lsdb::LsaId;
use crate::neighbor::{NeighEvent, NeighId};
use crate::packet::{ip_is_local, AUTH3};
use crate::proto::{AreaId, OspfProto};
use crate::*;
use bird_core::arena::Id;
use bird_core::lib::ip::{IP4_HEADER_LENGTH, IP6_HEADER_LENGTH};
use bird_core::locks::{LockId, LockSpec, LockType};
use bird_core::password::max_mac_length;
use bird_core::sys::strerror;
use bird_core::sock::{proto_err, proto_rx, sk_log_error, SkFlags, SkResult, SkType, SockHooks, SockParams, RX_QUEUE};

pub use show::SHOW_INTERFACE;

pub type IfaceId = Id<OspfIface>;

/// Identifiers of virtual links start here, those of additional interfaces on one
/// device at the lower one. Others are indexes of devices.
pub const VLINK_ID_OFFSET: u32 = 0x8000_0000;
const SHARED_ID_OFFSET: u32 = 0x4000_0000;

/// Delays of attempts to open a socket which has failed.
const RETRY_MIN: Btime = Btime::millis(if cfg!(test) { 50 } else { 5000 });
const RETRY_MAX: Btime = Btime::secs(300);

/// `OSPF_IS_*`, the order matters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum IfaceState {
    /// Waiting for a lock.
    Down = 0,
    /// No link.
    Loop = 1,
    Waiting = 2,
    Ptp = 3,
    DrOther = 4,
    Backup = 5,
    Dr = 6,
}
impl IfaceState {
    pub fn name(self) -> &'static str {
        ["Down", "Loopback", "Waiting", "PtP", "DROther", "Backup", "DR"][self as usize]
    }
}

/// `ISM_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IfaceEvent {
    Up,
    WaitTimer,
    BackupSeen,
    NeighborChange,
    Loop,
    Unloop,
    Down,
}

/// Configured neighbor of an NBMA or PtMP interface.
#[derive(Clone, Debug)]
pub struct NbmaNode {
    pub ip: IpAddr,
    pub eligible: bool,
    /// There is a neighbor with this address.
    pub found: bool,
}

/// The interface is a stub just because its socket could not be opened.
pub struct SocketFailure {
    timer: TimerId,
    delay: Btime,
}

/// `struct ospf_iface`
pub struct OspfIface {
    /// `None` for virtual links.
    pub iface: Option<Rc<Iface>>,
    /// Address the interface was created for. Virtual links have that of the
    /// interface they go through, `None` when they are down.
    pub addr: Option<Rc<Ifa>>,
    pub oa: AreaId,
    pub cf: Rc<OspfIfaceConfig>,
    pub name: String,
    pub ty: IfaceType,
    pub state: IfaceState,
    pub instance_id: u8,
    /// Identifier in OSPFv3 packets and the domain of LSAs of link scope, unique
    /// in the instance.
    pub iface_id: u32,

    /// In the order of discovery.
    pub neighbors: Vec<NeighId>,
    /// Number of fully adjacent neighbors, including those which restart
    /// gracefully.
    pub fadj: u32,
    pub nbma: Vec<NbmaNode>,

    /// Cost, more than 0xffff for an unusable virtual link.
    pub cost: u32,
    pub ecmp_weight: u8,
    pub priority: u8,
    pub helloint: u32,
    pub pollint: u32,
    pub waitint: u32,
    pub deadint: u32,
    pub rxmtint: u32,
    pub inftransdelay: u32,
    pub strictnbma: bool,
    pub check_link: bool,
    pub check_ttl: bool,
    pub ptp_netmask: bool,
    pub ptp_address: bool,
    pub link_lsa_suppression: bool,
    pub bfd: bool,

    /// Passive interface without a socket.
    pub stub: bool,
    pub sk: Option<SockId>,
    pub sk_failure: Option<SocketFailure>,
    pub lock: Option<LockId>,
    /// Member of the group of designated routers.
    pub sk_dr: bool,
    pub tx_length: u32,
    /// Length of all headers and trailers of a packet.
    pub tx_hdrlen: u32,
    pub autype: AuthType,
    pub passwords: Rc<Vec<bird_core::password::Password>>,
    /// Cryptographic sequence number of OSPFv2 and the time of its last use.
    pub csn: u32,
    pub csn_use: Btime,
    pub all_routers: IpAddr,
    /// `NONE` when there is no such address.
    pub des_routers: IpAddr,

    pub wait_timer: Option<TimerId>,
    pub hello_timer: Option<TimerId>,
    pub poll_timer: Option<TimerId>,

    /// Designated routers, both as addresses and as router IDs.
    pub drip: IpAddr,
    pub bdrip: IpAddr,
    pub drid: u32,
    pub bdrid: u32,
    /// Interface identifier of the designated router.
    pub dr_iface_id: u32,

    /// Transit area, peer and its address, and the interface a virtual link goes
    /// through.
    pub voa: AreaId,
    pub vid: u32,
    pub vip: IpAddr,
    pub vifa: Option<IfaceId>,

    /// LSAs waiting for flooding, each of them counted in `ret_count`.
    pub flood_queue: Vec<LsaId>,
    pub flood_queue_size: usize,

    pub link_lsa: Option<LsaId>,
    pub net_lsa: Option<LsaId>,
    pub pxn_lsa: Option<LsaId>,
    pub update_link_lsa: bool,
    pub update_net_lsa: bool,
    /// The link-LSA depends on the loopback address of the instance.
    pub loopback_addr_used: bool,

    pub flaps: IfaceFlaps,
    pub marked: bool,
}

impl OspfIface {
    /// Interface in the state Down with parameters from the configuration. The
    /// caller sets the rest.
    fn new(cf: Rc<OspfIfaceConfig>, oa: AreaId, name: String, ty: IfaceType) -> OspfIface {
        OspfIface {
            iface: None,
            addr: None,
            oa,
            name,
            ty,
            state: IfaceState::Down,
            instance_id: cf.instance_id(),
            iface_id: 0,
            neighbors: vec![],
            fadj: 0,
            nbma: vec![],
            cost: cf.cost,
            ecmp_weight: cf.ecmp_weight,
            priority: cf.priority,
            helloint: cf.helloint,
            pollint: cf.pollint,
            waitint: cf.waitint,
            deadint: cf.deadint,
            rxmtint: cf.rxmtint,
            inftransdelay: cf.inftransdelay,
            strictnbma: cf.strictnbma,
            check_link: cf.check_link,
            check_ttl: cf.ttl_security == TtlSecurity::On,
            ptp_netmask: false,
            ptp_address: false,
            link_lsa_suppression: false,
            bfd: cf.bfd,
            stub: false,
            sk: None,
            sk_failure: None,
            lock: None,
            sk_dr: false,
            tx_length: 0,
            tx_hdrlen: 0,
            autype: cf.autype,
            passwords: cf.passwords.clone(),
            csn: 0,
            csn_use: Btime::ZERO,
            all_routers: IpAddr::NONE,
            des_routers: IpAddr::NONE,
            wait_timer: None,
            hello_timer: None,
            poll_timer: None,
            drip: IpAddr::NONE,
            bdrip: IpAddr::NONE,
            drid: 0,
            bdrid: 0,
            dr_iface_id: 0,
            voa: AreaId::NONE,
            vid: 0,
            vip: IpAddr::NONE,
            vifa: None,
            flood_queue: vec![],
            flood_queue_size: 0,
            link_lsa: None,
            net_lsa: None,
            pxn_lsa: None,
            update_link_lsa: false,
            update_net_lsa: false,
            loopback_addr_used: false,
            flaps: IfaceFlaps::default(),
            marked: false,
            cf,
        }
    }

    pub fn is_vlink(&self) -> bool {
        self.ty == IfaceType::Vlink
    }
    /// Broadcast or NBMA network, which has a designated router.
    pub fn is_multiaccess(&self) -> bool {
        matches!(self.ty, IfaceType::Bcast | IfaceType::Nbma)
    }
    /// Own address, `NONE` for a virtual link which is down.
    pub fn ip(&self) -> IpAddr {
        self.addr.as_ref().map_or(IpAddr::NONE, |a| a.ip)
    }
    /// Expected value of the link data in the router-LSA of OSPFv2
    /// (`ospf_iface_get_data`): the interface identifier for unnumbered links, the
    /// address otherwise.
    pub fn link_data(&self) -> u32 {
        if self.ty == IfaceType::Ptp && !self.ptp_address {
            self.iface_id
        } else {
            self.ip().to_ip4().0
        }
    }
    pub fn has_link(&self) -> bool {
        self.iface.as_ref().is_some_and(|i| i.has(IfFlags::LINK_UP))
    }
    fn mtu(&self) -> u32 {
        self.iface.as_ref().map_or(0, |i| i.mtu.get()).clamp(MIN_PKT_SIZE, MAX_PKT_SIZE)
    }

    /// `ifa_tx_hdrlen`
    fn update_tx_hdrlen(&mut self, ospf2: bool) {
        self.tx_hdrlen = if ospf2 { IP4_HEADER_LENGTH } else { IP6_HEADER_LENGTH };
        if self.autype == AuthType::Crypt {
            self.tx_hdrlen += if ospf2 { 0 } else { AUTH3 as u32 };
            self.tx_hdrlen += max_mac_length(&self.passwords) as u32;
        }
    }
    /// `ifa_tx_length`, not for virtual links. The flood queue is not shrunk.
    fn update_tx_length(&mut self) {
        self.tx_length = if self.cf.tx_length != 0 { self.cf.tx_length } else { self.mtu() };
        self.flood_queue_size = self.flood_queue_size.max(self.tx_length as usize / 24);
    }
    /// `ifa_bufsize`
    fn rx_size(&self) -> usize {
        let size = if self.cf.rx_buffer != 0 { self.cf.rx_buffer } else { self.mtu() };
        size.max(self.tx_length) as usize
    }
}

/// How a socket reaches all routers on its network.
#[cfg_attr(test, allow(dead_code))]
pub enum ToAll {
    None,
    Broadcast,
    Multicast(IpAddr),
}

/// Open a socket and join the group.
#[cfg(not(test))]
fn open_socket(core: &mut Core, owner: Owner, par: SockParams, to_all: ToAll) -> SkResult<SockId> {
    let sk = core.sk_open(owner, par)?;
    let r = match to_all {
        ToAll::None => Ok(()),
        ToAll::Broadcast => core.sk_setup_broadcast(sk),
        ToAll::Multicast(group) => core.sk_setup_multicast(sk).and_then(|()| core.sk_join_group(sk, group)),
    };
    r.map(|()| sk).inspect_err(|_| core.sk_close(sk))
}
#[cfg(test)]
use crate::tests::open_socket;

/// Type according to flags of the device (`ospf_iface_classify`).
fn classify(cf: &OspfIfaceConfig, i: &Iface, a: &Ifa) -> IfaceType {
    if let Some(ty) = cf.ty {
        return ty;
    }
    let is_multicast = i.has(IfFlags::MULTICAST);
    if !a.opposite.is_zero() {
        return if is_multicast { IfaceType::Ptp } else { IfaceType::Ptmp };
    }
    match (i.has(IfFlags::MULTIACCESS), is_multicast) {
        (true, true) => IfaceType::Bcast,
        (true, false) => IfaceType::Nbma,
        (false, _) => IfaceType::Ptp,
    }
}
/// Whether a configuration is meant for a device and its address.
fn is_match(cf: &OspfIfaceConfig, i: &Iface, a: Option<&Ifa>) -> bool {
    let is_secondary = a.is_some_and(|a| a.has(IfFlags::IA_SECONDARY));
    (cf.secondary || !is_secondary) && cf.patt.matches(i, a)
}
/// `ospf_iface_stubby`
fn is_stubby(cf: &OspfIfaceConfig, ty: IfaceType, i: &Iface, a: &Ifa) -> bool {
    let is_host = matches!(ty, IfaceType::Bcast | IfaceType::Nbma) && a.has(IfFlags::IA_HOST);
    is_host || i.has(IfFlags::LOOPBACK) || cf.stub
}

/// Description of an interface for messages.
fn describe(ospf2: bool, name: &str, instance_id: u8, a: &Ifa) -> String {
    if !ospf2 {
        format!("{name} (IID {instance_id})")
    } else if a.has(IfFlags::IA_PEER) {
        format!("{name} (peer {})", a.opposite)
    } else {
        format!("{name} ({})", a.prefix)
    }
}

/// Creation and removal.
impl OspfProto {
    /// First interface on a system interface.
    #[cfg(test)]
    pub fn iface_find(&self, i: &Rc<Iface>) -> Option<IfaceId> {
        self.iface_list.iter().copied().find(|x| same_iface(self.ifaces[*x].iface.as_ref(), Some(i)))
    }

    /// Timer with a hook for an interface.
    pub fn iface_timer(
        &self,
        core: &mut Core,
        ifa: IfaceId,
        recurrent: u32,
        hook: fn(&mut OspfProto, &mut Core, IfaceId),
    ) -> TimerId {
        let hook = proto_hook(self.id, move |p: &mut OspfProto, core| {
            if p.ifaces.contains(ifa) {
                hook(p, core, ifa)
            }
        });
        core.timer_new(Owner::Proto(self.id), Btime::secs(recurrent as i64), Btime::ZERO, hook)
    }

    /// Identifier of a new interface: the index of the device, or another one when
    /// the device has more interfaces, so that their LSAs of link scope differ.
    fn new_iface_id(&self, i: &Iface) -> u32 {
        let is_free = |id: &u32| !self.ifaces.iter().any(|(_, x)| x.iface_id == *id);
        let index = i.index.get();
        Some(index).filter(is_free).or_else(|| (SHARED_ID_OFFSET..VLINK_ID_OFFSET).find(is_free)).unwrap_or(index)
    }

    /// `ospf_iface_new`
    fn iface_new(&mut self, core: &mut Core, oa: AreaId, dev: &Rc<Iface>, a: &Rc<Ifa>, cf: &Rc<OspfIfaceConfig>) {
        let ospf2 = self.ospf2;
        let what = describe(ospf2, &dev.name, cf.instance_id(), a);
        ptrace!(self, core, D_EVENTS, "Adding interface {what} to area {}", RouterId(self.areas[oa].id));

        let ty = classify(cf, dev, a);
        let mut i = OspfIface::new(cf.clone(), oa, dev.name.clone(), ty);
        i.iface = Some(dev.clone());
        i.addr = Some(a.clone());
        i.iface_id = self.new_iface_id(dev);
        i.stub = is_stubby(cf, ty, dev, a);
        i.update_tx_hdrlen(ospf2);
        i.update_tx_length();
        (i.ptp_netmask, i.ptp_address) = self.ptp_options(cf, a);
        if ospf2 {
            (i.drip, i.bdrip) = (IpAddr::NONE4, IpAddr::NONE4);
        }
        i.ty = usable_type(&i, dev, a, ospf2);
        if i.ty != ty {
            let (old, new) = (ty.name(), i.ty.name());
            log_warn!("{}: Cannot use interface {} as {old}, forcing {new}", self.name, dev.name);
        }
        if matches!(i.ty, IfaceType::Ptp | IfaceType::Ptmp) {
            i.link_lsa_suppression = cf.link_lsa_suppression;
        }
        i.nbma = self.usable_nbma(cf, a);
        let ifa = self.ifaces.insert(i);
        self.iface_list.push(ifa);
        self.rt.has_new_ifaces = true;

        let lock = LockSpec {
            ty: LockType::Ip,
            addr: if ospf2 { a.prefix.prefix() } else { IpAddr::NONE },
            addr_local: IpAddr::NONE,
            port: OSPF_PROTO,
            inst: cf.instance_id() as u32,
            iface: Some(dev.clone()),
            vrf: core.protos[self.id].vrf.clone(),
        };
        let hook = proto_hook(self.id, move |p: &mut OspfProto, core| p.iface_locked(core, ifa));
        self.ifaces[ifa].lock = Some(core.olock_acquire(Owner::Proto(self.id), lock, hook));
    }

    /// Values of options `ptp netmask` and `ptp address`. For compatibility, we may
    /// use the address even for unnumbered links.
    fn ptp_options(&self, cf: &OspfIfaceConfig, a: &Ifa) -> (bool, bool) {
        let is_numbered = !a.flags.get().intersects(IfFlags::IA_HOST | IfFlags::IA_PEER);
        let is_able = self.gr_mode == config::GrMode::Able;
        (cf.ptp_netmask.unwrap_or(is_numbered), cf.ptp_address.unwrap_or(is_numbered || !is_able))
    }

    /// Configured neighbors which belong to the interface.
    fn usable_nbma(&self, cf: &OspfIfaceConfig, a: &Ifa) -> Vec<NbmaNode> {
        let mut list = vec![];
        for nb in &cf.nbma {
            // In OSPFv3, the address is link-local while configured neighbors could have
            // a global one (although RFC 5340 C.5 says link-local addresses should be
            // used).
            if self.ospf2 && !ip_is_local(nb.ip, a) {
                continue;
            }
            if !self.ospf2 && !nb.ip.is_link_local() {
                log_warn!("{}: Configured neighbor address ({}) should be link-local", self.name, nb.ip);
            }
            list.push(NbmaNode { ip: nb.ip, eligible: nb.eligible, found: false });
        }
        list
    }

    /// The lock was granted (`ospf_iface_add`).
    fn iface_locked(&mut self, core: &mut Core, ifa: IfaceId) {
        let Some(i) = self.ifaces.get(ifa) else { return };
        if !i.stub && !self.iface_open(core, ifa) {
            let name = &self.ifaces[ifa].name;
            log_err!("{}: Cannot open socket for {name}, declaring as stub", self.name);
            self.ifaces[ifa].stub = true;
            self.sk_retry_later(core, ifa, RETRY_MIN);
        }
        self.iface_start(core, ifa);
    }
    /// Do iface UP, unless there is no link (then wait in the state Loop).
    fn iface_start(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &self.ifaces[ifa];
        let has_link = !i.check_link || i.has_link();
        if has_link && i.link_damped(core.now()).is_none() {
            return self.iface_sm(core, ifa, IfaceEvent::Up);
        }
        self.iface_chstate(core, ifa, IfaceState::Loop);
        if has_link {
            self.link_up(core, ifa);
        }
    }

    /// Open the socket and create timers. The error is logged.
    fn iface_open(&mut self, core: &mut Core, ifa: IfaceId) -> bool {
        match self.sk_open(core, ifa) {
            Ok(sk) => self.ifaces[ifa].sk = Some(sk),
            Err(e) => {
                sk_log_error(&self.name, &e);
                return false;
            }
        }
        let i = &self.ifaces[ifa];
        let (ty, helloint, pollint) = (i.ty, i.helloint, i.pollint);
        let hello = self.iface_timer(core, ifa, helloint, |p, core, ifa| {
            p.send_hello(core, ifa, HelloKind::Hello, None)
        });
        let poll = (ty == IfaceType::Nbma).then(|| {
            self.iface_timer(core, ifa, pollint, |p, core, ifa| p.send_hello(core, ifa, HelloKind::Poll, None))
        });
        let wait = matches!(ty, IfaceType::Bcast | IfaceType::Nbma).then(|| {
            self.iface_timer(core, ifa, 0, |p, core, ifa| {
                ptrace!(p, core, D_EVENTS, "Wait timer fired on {}", p.ifaces[ifa].name);
                p.iface_sm(core, ifa, IfaceEvent::WaitTimer);
            })
        });
        let i = &mut self.ifaces[ifa];
        (i.hello_timer, i.poll_timer, i.wait_timer) = (Some(hello), poll, wait);
        true
    }

    /// `ospf_sk_open`
    fn sk_open(&mut self, core: &mut Core, ifa: IfaceId) -> SkResult<SockId> {
        let ospf2 = self.ospf2;
        let i = &mut self.ifaces[ifa];
        let mut par = SockParams::new(SkType::Ip);
        par.af = Some(if ospf2 { Af::Ip4 } else { Af::Ip6 });
        par.dport = OSPF_PROTO;
        par.saddr = i.ip();
        par.iface = i.iface.clone();
        par.vrf = core.protos[self.id].vrf.clone();
        par.tos = Some(i.cf.tx_tos);
        par.priority = Some(i.cf.tx_priority);
        par.ttl = Some(if i.cf.ttl_security == TtlSecurity::Off { 1 } else { 255 });
        par.flags = SkFlags::LADDR_RX | if i.check_ttl { SkFlags::TTL_RX } else { SkFlags::empty() };
        par.rbsize = i.rx_size();
        par.rx_queue = RX_QUEUE;
        par.hooks = SockHooks {
            rx: proto_rx(self.id, move |p: &mut OspfProto, core, sk, data, info| {
                p.rx(core, ifa, sk, data, info);
                data.len()
            }),
            err: proto_err(self.id, move |p: &mut OspfProto, _, _, err| {
                let Some(i) = p.ifaces.get(ifa) else { return };
                log_err!("{}: Socket error on {}: {}", p.name, i.name, strerror(err));
            }),
            ..SockHooks::default()
        };
        let to_all = match i.ty {
            IfaceType::Bcast | IfaceType::Ptp if i.cf.real_bcast => {
                i.all_routers = i.addr.as_ref().map_or(IpAddr::NONE, |a| a.brd);
                i.des_routers = IpAddr::NONE;
                ToAll::Broadcast
            }
            IfaceType::Bcast | IfaceType::Ptp => {
                let group = |x: u32| {
                    let (v4, v6) = (Ip4(0xe000_0000 + x), Ip6::from_u128((0xff02 << 112) + x as u128));
                    if ospf2 { v4.into() } else { v6.into() }
                };
                (i.all_routers, i.des_routers) = (group(5), group(6));
                ToAll::Multicast(i.all_routers)
            }
            IfaceType::Nbma | IfaceType::Ptmp | IfaceType::Vlink => ToAll::None,
        };
        i.sk_dr = false;
        open_socket(core, Owner::Proto(self.id), par, to_all)
    }

    /// Follow whether we are a designated router.
    fn sk_update_dr(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &mut self.ifaces[ifa];
        let Some(sk) = i.sk.filter(|_| i.ty == IfaceType::Bcast && !i.des_routers.is_zero()) else { return };
        let is_dr = matches!(i.state, IfaceState::Backup | IfaceState::Dr);
        if i.sk_dr == is_dr {
            return;
        }
        i.sk_dr = is_dr;
        let r = if is_dr {
            core.sk_join_group(sk, i.des_routers)
        } else {
            core.sk_leave_group(sk, i.des_routers)
        };
        if let Err(e) = r {
            sk_log_error(&self.name, &e);
        }
    }

    fn sk_retry_later(&mut self, core: &mut Core, ifa: IfaceId, delay: Btime) {
        let timer = match self.ifaces[ifa].sk_failure.take() {
            Some(f) => f.timer,
            None => self.iface_timer(core, ifa, 0, OspfProto::sk_retry),
        };
        core.timer_start(timer, delay);
        self.ifaces[ifa].sk_failure = Some(SocketFailure { timer, delay });
    }
    /// Try again to open a socket of an interface declared as stub.
    fn sk_retry(&mut self, core: &mut Core, ifa: IfaceId) {
        if !self.iface_open(core, ifa) {
            let delay = self.ifaces[ifa].sk_failure.as_ref().map_or(RETRY_MIN, |f| f.delay);
            return self.sk_retry_later(core, ifa, (delay * 2).min(RETRY_MAX));
        }
        log_info!("{}: Socket for {} opened, not a stub any more", self.name, self.ifaces[ifa].name);
        self.iface_sm(core, ifa, IfaceEvent::Down);
        let i = &mut self.ifaces[ifa];
        i.stub = false;
        if let Some(f) = i.sk_failure.take() {
            core.timer_free(f.timer);
        }
        self.iface_start(core, ifa);
    }

    /// `ospf_iface_remove`
    pub fn iface_remove(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &mut self.ifaces[ifa];
        // Release LSAs from flood queue
        let queue = std::mem::take(&mut i.flood_queue);
        if i.is_vlink() {
            let (vid, voa) = (RouterId(i.vid), i.voa);
            ptrace!(self, core, D_EVENTS, "Removing vlink to {vid} via area {}", RouterId(self.areas[voa].id));
        }
        queue.into_iter().for_each(|en| self.lsa_release(en));
        self.iface_sm(core, ifa, IfaceEvent::Down);

        self.iface_list.retain(|x| *x != ifa);
        self.update_flood_list();
        self.rt.has_new_ifaces = true;
        let Some(i) = self.ifaces.remove(ifa) else { return };
        let timers = [i.hello_timer, i.poll_timer, i.wait_timer, i.sk_failure.map(|f| f.timer), i.flaps.timer];
        timers.into_iter().flatten().for_each(|t| core.timer_free(t));
        if let Some(sk) = i.sk {
            core.sk_close(sk);
        }
        if let Some(lock) = i.lock {
            core.olock_release(lock);
        }
    }
    /// Say goodbye to neighbors (`ospf_iface_shutdown`).
    pub fn iface_shutdown(&mut self, core: &mut Core, ifa: IfaceId) {
        self.send_hello(core, ifa, HelloKind::Shutdown, None);
    }
}

/// Type which is possible with the device and its address.
fn usable_type(i: &OspfIface, dev: &Iface, a: &Ifa, ospf2: bool) -> IfaceType {
    let has_flag = dev.has(if i.cf.real_bcast { IfFlags::BROADCAST } else { IfFlags::MULTICAST });
    let is_peer = ospf2 && a.has(IfFlags::IA_PEER);
    let ty = match i.ty {
        IfaceType::Bcast if is_peer => IfaceType::Ptp,
        IfaceType::Nbma if is_peer => IfaceType::Ptmp,
        ty => ty,
    };
    match ty {
        IfaceType::Bcast if !has_flag && !i.stub => IfaceType::Nbma,
        IfaceType::Ptp if !has_flag && !i.stub => IfaceType::Ptmp,
        ty => ty,
    }
}

/// State machine.
impl OspfProto {
    /// The interface goes down or loses its link (`ospf_iface_down`).
    fn iface_down(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &self.ifaces[ifa];
        if let Some(a) = i.addr.as_ref().filter(|_| !i.is_vlink()) {
            let what = describe(self.ospf2, &i.name, i.instance_id, a);
            ptrace!(self, core, D_EVENTS, "Removing interface {what} from area {}", RouterId(self.areas[i.oa].id));
            // First of all kill all the related vlinks
            for v in self.iface_list.clone() {
                if self.ifaces[v].vifa == Some(ifa) {
                    self.iface_sm(core, v, IfaceEvent::Down);
                }
            }
        }
        for n in self.ifaces[ifa].neighbors.clone() {
            self.neigh_sm(core, n, NeighEvent::KillNbr);
        }
        let i = &self.ifaces[ifa];
        for t in [i.hello_timer, i.poll_timer, i.wait_timer].into_iter().flatten() {
            core.timer_stop(t);
        }
        self.flush_iface_lsa(core, ifa, |i| &mut i.link_lsa);
        self.flush_iface_lsa(core, ifa, |i| &mut i.net_lsa);
        self.flush_iface_lsa(core, ifa, |i| &mut i.pxn_lsa);

        let i = &mut self.ifaces[ifa];
        if i.is_vlink() {
            (i.vifa, i.addr, i.cost, i.vip) = (None, None, 0, IpAddr::NONE);
            if let Some(sk) = i.sk.take() {
                core.sk_close(sk);
            }
        }
    }

    /// Handle changes of interface state (`ospf_iface_chstate`).
    pub fn iface_chstate(&mut self, core: &mut Core, ifa: IfaceId, state: IfaceState) {
        let i = &mut self.ifaces[ifa];
        let old = std::mem::replace(&mut i.state, state);
        if state == old {
            return;
        }
        let (oa, from, to) = (i.oa, old.name(), state.name());
        ptrace!(self, core, D_EVENTS, "Interface {} changed state from {from} to {to}", self.ifaces[ifa].name);

        self.sk_update_dr(core, ifa);
        if old > IfaceState::Loop && state <= IfaceState::Loop {
            self.iface_down(core, ifa);
        }
        // RFC 2328 12.4 Event 2 - iface state change
        self.notify_rt_lsa(oa);
        // RFC 5340 4.4.3 Event 1 - iface state change
        self.notify_link_lsa(ifa);
        // RFC 2328 12.4 Event 3 - iface enters/leaves DR state
        self.notify_net_lsa(ifa);
    }

    /// Interface state machine (`ospf_iface_sm`).
    ///
    /// This fully respects 9.3 of RFC 2328 except we have slightly different handling
    /// of states Down and Loop. We remove interfaces which are down. The state Down
    /// is used when an interface is waiting for a lock, the state Loop when it does
    /// not have a link.
    pub fn iface_sm(&mut self, core: &mut Core, ifa: IfaceId, event: IfaceEvent) {
        let Some(i) = self.ifaces.get(ifa) else { return };
        let state = i.state;
        match event {
            IfaceEvent::Up if state <= IfaceState::Loop => self.iface_up(core, ifa),
            IfaceEvent::BackupSeen | IfaceEvent::WaitTimer if state == IfaceState::Waiting => {
                self.dr_election(core, ifa)
            }
            IfaceEvent::NeighborChange if state >= IfaceState::DrOther => self.dr_election(core, ifa),
            IfaceEvent::Loop if state > IfaceState::Loop && i.check_link => {
                self.iface_chstate(core, ifa, IfaceState::Loop)
            }
            // Immediate go UP
            IfaceEvent::Unloop if state == IfaceState::Loop => self.iface_sm(core, ifa, IfaceEvent::Up),
            IfaceEvent::Down => self.iface_chstate(core, ifa, IfaceState::Down),
            _ => {}
        }
    }
    fn iface_up(&mut self, core: &mut Core, ifa: IfaceId) {
        if self.ifaces[ifa].is_vlink() && !self.vlink_open(core, ifa) {
            return;
        }
        let i = &self.ifaces[ifa];
        let secs = |s: u32| Btime::secs(s as i64);
        // Now, nothing should be adjacent
        let state = if !i.is_multiaccess() {
            IfaceState::Ptp
        } else if i.priority == 0 {
            IfaceState::DrOther
        } else {
            IfaceState::Waiting
        };
        let wait = (i.wait_timer.filter(|_| state == IfaceState::Waiting), secs(i.waitint));
        let timers = [wait, (i.hello_timer, secs(i.helloint)), (i.poll_timer, secs(i.pollint))];
        self.iface_chstate(core, ifa, state);
        for (timer, after) in timers {
            if let Some(t) = timer {
                core.timer_start(t, after);
            }
        }
        self.send_hello(core, ifa, HelloKind::Hello, None);
    }
}

/// Notifications.
impl OspfProto {
    /// Configurations for a device or its address, each with a different instance ID
    /// (`ospf_walk_matching_iface_patts`).
    ///
    /// In OSPFv2, interfaces are created for each address, in OSPFv3 for each
    /// device. We support instance IDs for both OSPFv2 (RFC 6549) and OSPFv3. The
    /// same instance ID must not match in more areas.
    fn matching_configs(&self, i: &Iface, a: Option<&Ifa>) -> Vec<(AreaId, Rc<OspfIfaceConfig>)> {
        let mut list: Vec<(AreaId, Rc<OspfIfaceConfig>)> = vec![];
        let mut is_ambiguous = false;
        for oa in self.area_list.iter().filter(|oa| !self.areas[**oa].marked) {
            let mut seen = vec![];
            for cf in &self.areas[*oa].cf.ifaces {
                let id = cf.instance_id();
                if seen.contains(&id) || !is_match(cf, i, a) {
                    continue;
                }
                seen.push(id);
                if list.iter().any(|(_, x)| x.instance_id() == id) {
                    is_ambiguous = true;
                } else {
                    list.push((*oa, cf.clone()));
                }
            }
        }
        if is_ambiguous {
            log_warn!("{}: Interface {} matches for multiple areas", self.name, i.name);
        }
        list
    }

    /// Whether an address is used to create interfaces.
    fn is_iface_address(&self, a: &Ifa) -> bool {
        if self.ospf2 {
            a.prefix.net_type() == NetType::Ip4 && a.scope > Scope::Link
        } else {
            let is_link = a.prefix.net_type() == NetType::Ip6 && a.scope == Scope::Link;
            is_link && !a.has(IfFlags::IA_SECONDARY)
        }
    }

    /// A secondary address does not need its own interface when there is another
    /// address of the same network which has one, preferably the primary address.
    fn is_redundant(&self, i: &Iface, a: &Rc<Ifa>, instance_id: u8) -> bool {
        if !self.ospf2 || !a.has(IfFlags::IA_SECONDARY) {
            return false;
        }
        let configs = || self.area_list.iter().map(|oa| &self.areas[*oa]).flat_map(|oa| oa.cf.ifaces.iter());
        let is_usable = |b: &&Rc<Ifa>| {
            let is_same_net = b.prefix == a.prefix && self.is_iface_address(b);
            is_same_net && configs().any(|cf| cf.instance_id() == instance_id && is_match(cf, i, Some(b)))
        };
        let addrs = i.addrs.borrow();
        // The first one of the best
        let best = addrs.iter().filter(is_usable).min_by_key(|b| b.has(IfFlags::IA_SECONDARY));
        best.is_some_and(|b| !Rc::ptr_eq(a, b))
    }

    /// Create an interface for a new address, unless there is a better one. An
    /// interface with a worse one is replaced.
    fn iface_add(&mut self, core: &mut Core, oa: AreaId, i: &Rc<Iface>, a: &Rc<Ifa>, cf: &Rc<OspfIfaceConfig>) {
        if self.is_redundant(i, a, cf.instance_id()) {
            return;
        }
        let is_worse = |ifa: &IfaceId| {
            let x = &self.ifaces[*ifa];
            let is_secondary = |b: &Rc<Ifa>| b.prefix == a.prefix && b.has(IfFlags::IA_SECONDARY);
            let is_same = same_iface(x.iface.as_ref(), Some(i)) && x.instance_id == cf.instance_id();
            is_same && x.addr.as_ref().is_some_and(is_secondary)
        };
        if let Some(old) = self.iface_list.iter().copied().find(is_worse).filter(|_| self.ospf2) {
            if self.ifaces[old].addr.as_ref().is_some_and(|b| Rc::ptr_eq(a, b)) {
                return;
            }
            self.iface_shutdown(core, old);
            self.iface_remove(core, old);
        }
        self.iface_new(core, oa, i, a, cf);
    }

    /// `ospf_ifa_notify2`, `ospf_ifa_notify3`
    pub fn addr_changed(&mut self, core: &mut Core, change: IfChange, a: &Rc<Ifa>) {
        let Some(i) = a.iface.upgrade() else { return };
        if self.is_iface_address(a) {
            if change.contains(IfChange::UP) {
                for (oa, cf) in self.matching_configs(&i, self.ospf2.then_some(a)) {
                    self.iface_add(core, oa, &i, a, &cf);
                }
            }
            if change.contains(IfChange::DOWN) {
                for ifa in self.iface_list.clone() {
                    let x = self.ifaces.get(ifa).filter(|x| !x.is_vlink());
                    if x.and_then(|x| x.addr.as_ref()).is_some_and(|b| Rc::ptr_eq(a, b)) {
                        self.iface_remove(core, ifa);
                    }
                }
                self.replace_address(core, &i, a);
            }
        } else if !self.ospf2 && a.scope > Scope::Link && a.prefix.net_type() == self.af {
            // RFC 5340 4.4.3 Event 5 - prefix added/deleted
            for ifa in self.iface_list.clone() {
                if same_iface(self.ifaces[ifa].iface.as_ref(), Some(&i)) {
                    self.notify_link_lsa(ifa);
                    self.rt.has_new_ifaces = true;
                    let oa = self.ifaces[ifa].oa;
                    self.notify_rt_lsa(oa);
                }
            }
        }
    }
    /// A secondary address which was not needed may be used now, instead of the
    /// removed one from the same network.
    fn replace_address(&mut self, core: &mut Core, i: &Rc<Iface>, old: &Rc<Ifa>) {
        if !self.ospf2 {
            return;
        }
        let is_candidate = |b: &&Rc<Ifa>| b.prefix == old.prefix && b.has(IfFlags::IA_SECONDARY);
        let candidates: Vec<_> = i.addrs.borrow().iter().filter(is_candidate).cloned().collect();
        for b in candidates {
            for (oa, cf) in self.matching_configs(i, Some(&b)) {
                self.iface_add(core, oa, i, &b, &cf);
            }
        }
    }

    /// `ospf_if_notify`
    pub fn device_changed(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        // Going up means that there are no such ifaces yet
        if change.contains(IfChange::UP) {
            return;
        }
        // Even shutting down iface also shuts down the vlinks, but vlinks are not
        // removed and stay in the list even when down.
        for ifa in self.iface_list.clone() {
            if !same_iface(self.ifaces[ifa].iface.as_ref(), Some(i)) {
                continue;
            }
            if change.contains(IfChange::DOWN) {
                self.iface_remove(core, ifa);
                continue;
            }
            if change.contains(IfChange::LINK) {
                self.link_changed(core, ifa);
            }
            if change.contains(IfChange::MTU) {
                self.mtu_changed(core, ifa);
            }
        }
    }
    /// `ospf_iface_change_mtu`
    fn mtu_changed(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &mut self.ifaces[ifa];
        i.update_tx_length();
        let mtu = i.iface.as_ref().map_or(0, |i| i.mtu.get());
        if let Some(sk) = i.sk {
            // We do not shrink dynamic buffers
            let size = i.rx_size();
            if size > core.socks[sk].par.rbsize {
                core.sk_set_rbsize(sk, size);
            }
        }
        ptrace!(self, core, D_EVENTS, "Interface {} changed MTU to {mtu}", self.ifaces[ifa].name);
    }
}
