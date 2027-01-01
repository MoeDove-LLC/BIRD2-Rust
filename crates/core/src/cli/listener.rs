//! A prepared listener owns its name and descriptor. Only publication puts it
//! in the event loop. A failed preparation never borrows a live descriptor.

use super::{CliConfig, CliState, Core, Owner, SockHooks, SockId};
use crate::conf::Config;
use crate::output::{file_id, FileId};
use crate::sock::{Af, SkType, SockParams};
use bird_lib::text;
use bird_sys::{errno_of, proc, strerror, unix};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn error(what: &str, cf: &CliConfig, e: io::Error) -> String {
    format!("Cannot {what} control socket {}: {}", cf.name, strerror(errno_of(&e)))
}

fn matches_main(cf: &CliConfig, socket: bool, links: u64, uid: u32) -> bool {
    // With no chown, bind leaves the node owned by the invoking user.
    let owner = if (cf.uid, cf.gid) == (0, 0) { proc::effective_uid() } else { cf.uid };
    socket && links == 1 && uid == owner
}

/// Check a control path without probing or claiming it. An existing socket
/// may belong to the running daemon. Only preparation can decide on reuse.
pub fn check_listener_path(path: &Path) -> Result<(), String> {
    Place::name(path).map_err(|_| format!("Invalid control socket path {path:?}"))?;
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => Ok(()),
        Ok(_) => Err(format!("Refusing to replace {path:?} with a control socket")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot prepare {path:?}: {e}")),
    }
}

/// Different names of a directory (e.g. /var/run and /run) can refer to the
/// same entry. Keep the original directory open even if it is renamed.
struct Place {
    dir: File,
    key: proc::EntryKey,
}

impl Place {
    fn name(path: &Path) -> io::Result<&OsStr> {
        if path.as_os_str().len() > unix::MAX_PATH {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        proc::entry_name(path).ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))
    }

    fn resolve(cf: &CliConfig) -> io::Result<Self> {
        let path = text::path(&cf.name);
        let name = Self::name(&path)?;
        let dir = File::options()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(proc::entry_parent(&path))?;
        let key = proc::entry_key(&fs::metadata(fd_path(&dir))?, name);
        Ok(Self { dir, key })
    }

    fn configured(&self, cf: &CliConfig) -> io::Result<PathBuf> {
        let path = text::path(&cf.name);
        if path.file_name() != Some(&self.key.1)
            || file_id(&proc::entry_parent(&path).metadata()?) != self.key.0
        {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(path)
    }

    fn path(&self) -> PathBuf {
        fd_path(&self.dir).join(&self.key.1)
    }

    fn pin(&self) -> io::Result<File> {
        File::options().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(self.path())
    }

    fn verify(&self, cf: &CliConfig, owned: FileId) -> io::Result<Option<Metadata>> {
        use io::ErrorKind::NotFound;

        let path = self.configured(cf)?;
        match (fs::symlink_metadata(path), fs::symlink_metadata(self.path())) {
            (Ok(m), Ok(at)) if file_id(&m) == owned && file_id(&at) == owned => Ok(Some(m)),
            // Only a missing final component in the same directory permits a new bind.
            (Err(e), Err(at)) if e.kind() == NotFound && at.kind() == NotFound => Ok(None),
            (Err(e), _) | (_, Err(e)) => Err(e),
            _ => Err(io::Error::from_raw_os_error(libc::ESTALE)),
        }
    }

    /// Only for the dedicated main path, with starts serialized. Between
    /// bind and listen even a new socket would refuse connections.
    fn remove_stale(&self, cf: &CliConfig, path: &Path) -> io::Result<bool> {
        let entry = self.pin()?;
        let owned = file_id(&entry.metadata()?);
        let check = || {
            let m = self.verify(cf, owned)?.ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            if !matches_main(cf, m.file_type().is_socket(), m.nlink(), m.uid()) {
                return Err(io::Error::from_raw_os_error(libc::EADDRINUSE));
            }
            Ok(())
        };
        check()?;
        if unix::is_served(path)? {
            return Ok(false);
        }
        check()?;
        fs::remove_file(self.path())?;
        Ok(true)
    }

    fn remove(&self, owned: FileId) {
        let path = self.path();
        let result = match fs::symlink_metadata(&path) {
            Ok(m) if file_id(&m) == owned => fs::remove_file(&path),
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => return,
        };
        if let Err(e) = result {
            crate::log_err!("Cannot remove control socket {:?}: {e}", self.key.1);
        }
    }
}

/// The socket descriptor and the directory entry have different inode
/// numbers. Pin the latter too, so that an unlinked inode cannot be recycled.
struct Binding {
    place: Place,
    entry: File,
    owned: FileId,
}

impl Binding {
    fn claim(place: Place, owned: FileId) -> io::Result<Self> {
        let entry = match place.pin() {
            Ok(entry) => entry,
            Err(e) => {
                place.remove(owned);
                return Err(e);
            }
        };
        let binding = Self { place, entry, owned };
        if file_id(&binding.entry.metadata()?) != owned {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(binding)
    }

    fn verify(&self, cf: &CliConfig) -> io::Result<Option<Metadata>> {
        self.place.verify(cf, self.owned)
    }

    fn reusable(&self, cf: &CliConfig) -> Result<bool, String> {
        let Some(m) = self.verify(cf).map_err(|e| error("verify", cf, e))? else {
            return Ok(false);
        };
        self.permissions(cf, &m, false)?;
        Ok(true)
    }

    fn apply(&self, cf: &CliConfig) -> Result<(), String> {
        let m = self
            .verify(cf)
            .and_then(|m| m.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT)))
            .map_err(|e| error("verify", cf, e))?;
        self.permissions(cf, &m, true)
    }

    fn permissions(&self, cf: &CliConfig, m: &Metadata, apply: bool) -> Result<(), String> {
        let owner = (cf.uid, cf.gid);
        let chown = owner != (0, 0) && owner != (m.uid(), m.gid());
        let chmod = (m.mode() & 0o7777) != cf.mode;
        if !chown && !chmod {
            return Ok(());
        }
        if !apply {
            return unix::check_permissions(m.uid(), chown.then_some(owner))
                .map_err(|e| error("change permissions of", cf, e));
        }
        // Change only the pinned entry, even if a name is replaced.
        let path = fd_path(&self.entry);
        if chown {
            unix::chown(&path, cf.uid, cf.gid).map_err(|e| error("chown", cf, e))?;
        }
        unix::chmod(&path, cf.mode).map_err(|e| error("chmod", cf, e))
    }
}

impl Drop for Binding {
    /// Remove the entry when its listener goes away (`cli_deafen`).
    fn drop(&mut self) {
        self.place.remove(self.owned);
    }
}

pub(super) struct Listener {
    pub(super) sock: SockId,
    pub(super) cf: CliConfig,
    binding: Binding,
}

struct Pending {
    cf: CliConfig,
    binding: Binding,
    fd: OwnedFd,
}

impl Pending {
    /// Bind and listen before registration with the event loop (`cli_listen`).
    fn open(cf: CliConfig, place: Place) -> Result<Self, String> {
        let create = |e| error("create", &cf, e);
        let path = place.configured(&cf).map_err(create)?;
        let fd = unix::bind(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::AddrInUse {
                format!("{}. Existing entry kept. Check its owner before retrying", create(e))
            } else {
                create(e)
            }
        })?;
        Self::listen(cf, place, &path, fd)
    }

    fn listen(cf: CliConfig, place: Place, path: &Path, fd: OwnedFd) -> Result<Self, String> {
        let create = |e| error("create", &cf, e);
        let m = fs::symlink_metadata(path).map_err(create)?;
        if !m.file_type().is_socket() {
            return Err(create(io::Error::from_raw_os_error(libc::ESTALE)));
        }
        let binding = Binding::claim(place, file_id(&m)).map_err(create)?;
        binding.apply(&cf)?;
        unix::start_listening(fd.as_fd()).map_err(create)?;
        Ok(Self { cf, binding, fd })
    }
}

struct Wanted {
    source: Option<usize>,
    cf: CliConfig,
    place: Place,
}

fn wanted(main: Option<&CliConfig>, extra: &[CliConfig]) -> Result<Vec<Wanted>, (Option<usize>, String)> {
    let mut wanted: Vec<Wanted> = Vec::new();
    let first = main.into_iter().map(|cf| (None, cf));
    let rest = extra.iter().enumerate().map(|(i, cf)| (Some(i), cf));
    for (source, cf) in first.chain(rest) {
        let place = Place::resolve(cf).map_err(|e| (source, error("create", cf, e)))?;
        if let Some(w) = wanted.iter_mut().find(|w| w.place.key == place.key) {
            // Keep the exact -s spelling visible in /proc/net/unix after a rebind.
            // The last cli declaration still supplies the settings and error location.
            let name = main.filter(|m| m.name == w.cf.name).unwrap_or(cf).name.clone();
            w.cf = CliConfig { name, ..*cf };
            w.source = source;
        } else {
            wanted.push(Wanted { source, cf: cf.clone(), place });
        }
    }
    Ok(wanted)
}

#[derive(Default)]
pub(crate) struct PreparedCli {
    reuse: Vec<(SockId, CliConfig)>,
    add: Vec<Pending>,
}

impl CliState {
    pub(crate) fn listener_configs(&self) -> impl Iterator<Item = &CliConfig> {
        self.main.iter().chain(self.listeners.iter().map(|l| &l.cf))
    }
}

impl Core {
    /// Open the main control socket (`cli_init_unix`).
    pub fn cli_init(&mut self, cf: CliConfig) -> Result<(), String> {
        let failed = |e: String| {
            crate::log_err!("{e}");
            "Won't run without control socket".to_owned()
        };
        let create = |e| failed(error("create", &cf, e));
        let place = Place::resolve(&cf).map_err(create)?;
        let path = place.configured(&cf).map_err(create)?;
        let startup = self.config.is_none() && self.cli.main.is_none() && path == self.params.control_socket;
        let fd = match unix::bind(&path) {
            Err(e) if startup && e.raw_os_error() == Some(libc::EADDRINUSE) => {
                if !place.remove_stale(&cf, &path).map_err(create)? {
                    return Err("I found another BIRD running.".to_owned());
                }
                unix::bind(&place.configured(&cf).map_err(create)?)
            }
            result => result,
        }
        .map_err(create)?;
        self.cli_register(Pending::listen(cf.clone(), place, &path, fd).map_err(failed)?);
        self.cli.main = Some(cf);
        Ok(())
    }

    fn cli_register(&mut self, Pending { cf, binding, fd }: Pending) {
        let mut par = SockParams::new(SkType::UnixPassive);
        par.path = Some(text::path(&cf.name));
        par.rbsize = 4096;
        par.fast_rx = true;
        par.hooks = SockHooks {
            accept: Some(Rc::new(Core::cli_connect)),
            err: Some(Rc::new(|core: &mut Core, _, errno| {
                if CliState::debug_level(core) > 0 {
                    crate::log_info!("Failed to accept CLI connection: {}", strerror(errno));
                }
            })),
            ..SockHooks::default()
        };
        let af = Af::of(par.saddr, par.daddr);
        let sock = self.sk_insert(Owner::Core, par, af, fd);
        self.cli.listeners.push(Listener { sock, cf, binding });
    }

    pub(crate) fn cli_prepare(&self, new: &Config) -> Result<PreparedCli, (Option<usize>, String)> {
        let mut plan = PreparedCli::default();
        for Wanted { source, cf, place } in wanted(self.cli.main.as_ref(), &new.cli)? {
            if let Some(l) = self.cli.listeners.iter().find(|l| l.binding.place.key == place.key) {
                if l.binding.reusable(&cf).map_err(|e| (source, e))? {
                    plan.reuse.push((l.sock, cf));
                    continue;
                }
            }
            plan.add.push(Pending::open(cf, place).map_err(|e| (source, e))?);
        }
        Ok(plan)
    }

    /// Switch the set of active listeners (`cli_commit`).
    pub(crate) fn cli_publish(&mut self, mut plan: PreparedCli, problems: &mut Vec<String>) {
        let mut disabled = |e| problems.push(format!("{e}. Listener disabled"));
        for mut l in std::mem::take(&mut self.cli.listeners) {
            if let Some(i) = plan.reuse.iter().position(|(sock, _)| *sock == l.sock) {
                let (_, cf) = plan.reuse.swap_remove(i);
                // Do not accept with the wrong access policy on a late failure.
                match l.binding.apply(&cf) {
                    Ok(()) => {
                        l.cf = cf;
                        self.cli.listeners.push(l);
                        continue;
                    }
                    Err(e) => disabled(e),
                }
            }
            self.sk_close(l.sock);
        }
        for pending in plan.add {
            if let Err(e) = pending.binding.apply(&pending.cf) {
                disabled(e);
            } else {
                self.cli_register(pending);
            }
        }
    }

    /// Stop accepting new sessions on extra listeners at shutdown admission.
    /// Even with aliases, `wanted` preserves the original spelling of the main path.
    pub(crate) fn cli_close_extras(&mut self) {
        for l in std::mem::take(&mut self.cli.listeners) {
            if self.cli.main.as_ref().is_some_and(|m| m.name == l.cf.name) {
                self.cli.listeners.push(l);
            } else {
                self.sk_close(l.sock);
            }
        }
    }

    /// Close all control sockets when the daemon ends.
    pub fn cli_shutdown(&mut self) {
        for s in self.cli.sessions.clone() {
            self.cli_flush(&s);
        }
        for l in std::mem::take(&mut self.cli.listeners) {
            self.sk_close(l.sock);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    // Ordinary files suffice to test name ownership without opening a listener.
    fn claim(path: &Path) -> (CliConfig, Binding) {
        File::create_new(path).unwrap();
        let cf = CliConfig {
            name: path.to_str().unwrap().to_owned(),
            restricted: false,
            uid: 0,
            gid: 0,
            mode: 0o600,
        };
        let place = Place::resolve(&cf).unwrap();
        let binding = Binding::claim(place, file_id(&path.metadata().unwrap())).unwrap();
        (cf, binding)
    }

    #[test]
    fn only_a_missing_entry_can_be_recreated() {
        let dir = crate::testutil::temp_dir("cli-missing");
        let path = dir.join("ctl");
        let (cf, old) = claim(&path);
        assert!(old.reusable(&cf).unwrap());
        fs::remove_file(&path).unwrap();
        assert!(!old.reusable(&cf).unwrap());
        assert!(old.apply(&cf).is_err());

        symlink("absent", &path).unwrap();
        assert!(old.reusable(&cf).is_err());
        fs::remove_file(&path).unwrap();
        let (_, new) = claim(&path);
        assert!(old.reusable(&cf).is_err());
        drop(old);
        assert!(new.reusable(&cf).unwrap());
        drop(new);
        assert!(!path.exists());
    }

    #[test]
    fn aliases_override_options_but_preserve_the_main_address() {
        let base = crate::testutil::temp_dir("cli-alias");
        let dir = base.join("run");
        fs::create_dir(&dir).unwrap();
        let (main, old) = claim(&dir.join("ctl"));
        symlink(&dir, base.join("link")).unwrap();
        let alias = CliConfig { name: base.join("link/ctl").to_str().unwrap().into(), ..main.clone() };
        let last = CliConfig {
            name: dir.join("./ctl").to_str().unwrap().into(),
            restricted: true,
            uid: 12,
            gid: 34,
            mode: 0o640,
        };
        let extra = [alias, last.clone()];
        assert_ne!(last.name, main.name);
        fs::rename(&dir, base.join("old")).unwrap();
        assert!(old.reusable(&main).is_err());
        fs::create_dir(&dir).unwrap();
        assert!(old.reusable(&main).is_err());

        let entries = wanted(Some(&main), &extra).unwrap();
        assert_eq!(entries.len(), 1);
        let w = &entries[0];
        assert_ne!(w.place.key, old.place.key);
        assert_eq!(w.source, Some(1));
        assert_eq!(w.cf, CliConfig { name: main.name.clone(), ..last });
        assert_eq!(w.place.configured(&w.cf).unwrap().as_os_str(), main.name.as_str());

        let entries = wanted(None, &extra).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].cf, last);
    }

    #[test]
    fn aliases_must_be_valid_socket_paths() {
        let dir = crate::testutil::temp_dir("cli-name");
        let (main, _binding) = claim(&dir.join("ctl"));
        for name in [
            format!("{}/", main.name),
            format!("{}/.", main.name),
            format!("{}/{}ctl", dir.display(), "./".repeat(unix::MAX_PATH)),
        ] {
            let extra = [main.clone(), CliConfig { name, ..main.clone() }];
            assert_eq!(wanted(Some(&main), &extra).err().unwrap().0, Some(1));
        }
    }

    #[test]
    fn late_listener_failures_join_other_publication_errors() {
        let dir = crate::testutil::temp_dir("cli-handover");
        let pending = |name: &str| {
            let (cf, binding) = claim(&dir.join(name));
            let fd = binding.entry.try_clone().unwrap().into();
            Pending { cf, binding, fd }
        };
        let mut core = Core::new(vec![]);
        core.cli_register(pending("reuse"));
        let old = &core.cli.listeners[0];
        let plan = PreparedCli { reuse: vec![(old.sock, old.cf.clone())], add: vec![pending("new")] };
        fs::remove_file(dir.join("reuse")).unwrap();
        fs::remove_file(dir.join("new")).unwrap();

        let mut problems = vec!["log failure".to_owned()];
        core.cli_publish(plan, &mut problems);
        assert!(core.cli.listeners.is_empty());
        assert_eq!(problems.len(), 3);
        assert_eq!(problems[0], "log failure");
        for name in ["/reuse", "/new"] {
            assert!(problems.iter().any(|p| p.contains(name)));
        }
    }

    #[test]
    fn stale_main_requires_one_socket_with_the_expected_owner() {
        let mut cf = CliConfig { name: "ctl".into(), restricted: false, uid: 0, gid: 0, mode: 0o660 };
        let uid = proc::effective_uid();
        assert!(matches_main(&cf, true, 1, uid));
        assert!(!matches_main(&cf, true, 1, uid ^ 1));
        cf.uid = 42;
        assert!(matches_main(&cf, true, 1, 42));
        assert!(!matches_main(&cf, true, 1, 0));
        assert!(!matches_main(&cf, false, 1, 42));
        assert!(!matches_main(&cf, true, 2, 42));
        assert!(!matches_main(&cf, true, 0, 42));
    }

    #[test]
    fn shutdown_closes_extra_listeners_before_waiting_for_retirement() {
        use crate::conf::{symbols::Scope, CommitResult, Reconfig, SysdepHooks};
        use bird_lib::Btime;

        let mut core = Core::new(vec![]);
        let apply = |core: &mut Core| {
            let cf = Config::new("test", core.now(), Scope::root());
            cf.router_id.set(1);
            core.config_commit(cf, Reconfig::Hard, Btime::ZERO)
        };
        assert_eq!(apply(&mut core), CommitResult::Done);
        let old = core.config.clone().unwrap();
        core.config_add_obstacle(&old);
        assert_eq!(apply(&mut core), CommitResult::Progress);
        core.sysdep = SysdepHooks::daemon();

        let dir = crate::testutil::temp_dir("cli-stop");
        let mut register = |name: &str| {
            let (cf, binding) = claim(&dir.join(name));
            let fd = binding.entry.try_clone().unwrap().into();
            core.cli_register(Pending { cf: cf.clone(), binding, fd });
            cf
        };
        register("extra");
        let main = register("main");
        register("replaced");
        core.cli.main = Some(main);
        fs::remove_file(dir.join("replaced")).unwrap();
        fs::write(dir.join("replaced"), b"other").unwrap();
        let (reader, _writer) = std::io::pipe().unwrap();
        let sock = core.sk_insert(Owner::Core, SockParams::new(SkType::Unix), Af::Ip6, reader.into());
        let session = core.cli_new(sock, true);

        core.order_shutdown(false);
        assert!(core.config_queue_id().is_some());
        assert!(!dir.join("extra").exists());
        assert_eq!(fs::read(dir.join("replaced")).unwrap(), b"other");
        assert!(dir.join("main").exists());
        assert!(core.sk_can_send(sock));
        core.cli_close(&session);
        core.cli_shutdown();
        assert!(!dir.join("main").exists());
    }

    #[test]
    fn cleanup_uses_the_bound_directory() {
        let base = crate::testutil::temp_dir("cli-moved");
        let dir = base.join("run");
        let old = base.join("old");
        let path = dir.join("ctl");
        fs::create_dir(&dir).unwrap();
        let (cf, binding) = claim(&path);
        symlink(&dir, base.join("link")).unwrap();
        let mut alias = cf.clone();
        alias.name = base.join("link/ctl").to_str().unwrap().to_owned();
        assert_eq!(Place::resolve(&alias).unwrap().key, binding.place.key);
        assert!(binding.reusable(&alias).unwrap());

        fs::rename(&dir, &old).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::hard_link(old.join("ctl"), &path).unwrap();
        assert_ne!(Place::resolve(&cf).unwrap().key, binding.place.key);
        assert!(binding.verify(&cf).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"other").unwrap();
        assert!(binding.verify(&cf).is_err());
        drop(binding);
        assert!(!old.join("ctl").exists());
        assert_eq!(fs::read(path).unwrap(), b"other");
    }

    #[test]
    fn a_replacement_is_never_chmodded_or_removed() {
        let dir = crate::testutil::temp_dir("cli-replaced");
        let path = dir.join("ctl");
        let (cf, binding) = claim(&path);
        let mode = || path.metadata().unwrap().mode() & 0o777;
        unix::chmod(&path, 0o640).unwrap();
        assert!(binding.reusable(&cf).unwrap());
        assert_eq!(mode(), 0o640);
        binding.apply(&cf).unwrap();
        assert_eq!(mode(), 0o600);

        let old = dir.join("old");
        fs::rename(&path, &old).unwrap();
        symlink(&old, &path).unwrap();
        assert!(binding.place.pin().unwrap().metadata().unwrap().is_symlink());
        assert!(binding.verify(&cf).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"other").unwrap();
        unix::chmod(&path, 0o644).unwrap();
        assert!(binding.reusable(&cf).is_err());
        assert!(binding.apply(&cf).is_err());
        drop(binding);
        assert_eq!(mode(), 0o644);
    }
}
