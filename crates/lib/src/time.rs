//! Time values and formatting (`lib/timer.[ch]`).

use std::borrow::Cow;
use std::fmt;

/// Time in microseconds, either a duration or a point on the monotonic clock.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Btime(pub i64);

pub const S: Btime = Btime(1_000_000);
pub const MS: Btime = Btime(1_000);
pub const US: Btime = Btime(1);

impl Btime {
    pub const ZERO: Btime = Btime(0);
    pub const INFINITY: Btime = Btime(i64::MAX);
    pub const fn secs(n: i64) -> Btime {
        Btime(n * 1_000_000)
    }
    pub const fn millis(n: i64) -> Btime {
        Btime(n * 1_000)
    }
    pub const fn micros(n: i64) -> Btime {
        Btime(n)
    }
    /// Whole seconds, rounded down (`TO_S`).
    pub const fn to_s(self) -> i64 {
        self.0 / 1_000_000
    }
    pub const fn to_ms(self) -> i64 {
        self.0 / 1_000
    }
    pub const fn to_us(self) -> i64 {
        self.0
    }
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
    /// Current monotonic time.
    pub fn now_mono() -> Btime {
        let now = Btime::clock(libc::CLOCK_MONOTONIC);
        #[cfg(feature = "test-clock")]
        let now = now + test_clock::OFFSET.get();
        now
    }
    /// Current wall clock time since the epoch.
    pub fn now_real() -> Btime {
        Btime::clock(libc::CLOCK_REALTIME)
    }
    fn clock(id: libc::clockid_t) -> Btime {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid place for the result.
        let r = unsafe { libc::clock_gettime(id, &mut ts) };
        assert!(r == 0, "clock_gettime failed");
        Btime(ts.tv_sec * 1_000_000 + ts.tv_nsec / 1000)
    }
}

/// Point on the monotonic clock in six octets, for objects which exist in millions. The
/// highest value is almost nine years after the start of the computer, later times are not
/// distinguished.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct ShortTime([u16; 3]);

impl From<Btime> for ShortTime {
    #[inline]
    fn from(t: Btime) -> ShortTime {
        let t = t.0.clamp(0, (1 << 48) - 1);
        ShortTime([t as u16, (t >> 16) as u16, (t >> 32) as u16])
    }
}
impl From<ShortTime> for Btime {
    #[inline]
    fn from(ShortTime([a, b, c]): ShortTime) -> Btime {
        Btime(i64::from(a) | i64::from(b) << 16 | i64::from(c) << 32)
    }
}
impl fmt::Debug for ShortTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Btime::from(*self).fmt(f)
    }
}

/// Tests of long processes move the monotonic clock instead of waiting. Programs are built
/// without that.
#[cfg(feature = "test-clock")]
pub mod test_clock {
    use super::Btime;
    use std::cell::Cell;

    thread_local! {
        pub(super) static OFFSET: Cell<Btime> = const { Cell::new(Btime::ZERO) };
    }
    /// Let the time pass for the current thread.
    pub fn advance(by: Btime) {
        OFFSET.set(OFFSET.get() + by);
    }
}

impl std::ops::Add for Btime {
    type Output = Btime;
    fn add(self, o: Btime) -> Btime {
        Btime(self.0.saturating_add(o.0))
    }
}
impl std::ops::Sub for Btime {
    type Output = Btime;
    fn sub(self, o: Btime) -> Btime {
        Btime(self.0.saturating_sub(o.0))
    }
}
impl std::ops::Mul<i64> for Btime {
    type Output = Btime;
    fn mul(self, o: i64) -> Btime {
        Btime(self.0.saturating_mul(o))
    }
}
impl std::ops::Div<i64> for Btime {
    type Output = Btime;
    fn div(self, o: i64) -> Btime {
        Btime(self.0 / o)
    }
}
impl std::ops::AddAssign for Btime {
    fn add_assign(&mut self, o: Btime) {
        *self = *self + o
    }
}
impl std::ops::SubAssign for Btime {
    fn sub_assign(&mut self, o: Btime) {
        *self = *self - o
    }
}

/// Seconds with three decimals (`%t`). The precision may be overridden, as in
/// `{:.0}` or `{:.6}`.
impl fmt::Display for Btime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prec = f.precision().unwrap_or(3).min(6) as u32;
        let v = self.0.unsigned_abs();
        let (s, us) = (v / 1_000_000, v % 1_000_000);
        let text = if prec == 0 {
            s.to_string()
        } else {
            format!("{s}.{:0w$}", us / 10u64.pow(6 - prec), w = prec as usize)
        };
        f.pad_integral(self.0 >= 0, "", &text)
    }
}
impl fmt::Debug for Btime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Format of absolute times in logs and CLI output.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeFormat {
    /// `strftime` format, extended by `%3f` / `%6f` for fractions of a second.
    pub fmt1: Cow<'static, str>,
    /// Used instead of `fmt1` for times further away than `limit`.
    pub fmt2: Option<Cow<'static, str>>,
    pub limit: Btime,
}

impl TimeFormat {
    fn iso_short(format: &'static str) -> TimeFormat {
        TimeFormat { fmt1: format.into(), fmt2: Some("%F".into()), limit: Btime::secs(20 * 3600) }
    }
    fn iso_long(format: &'static str) -> TimeFormat {
        TimeFormat { fmt1: format.into(), fmt2: None, limit: Btime::ZERO }
    }
    pub fn iso_short_s() -> Self {
        Self::iso_short("%T")
    }
    pub fn iso_short_ms() -> Self {
        Self::iso_short("%T.%3f")
    }
    pub fn iso_short_us() -> Self {
        Self::iso_short("%T.%6f")
    }
    pub fn iso_long_s() -> Self {
        Self::iso_long("%F %T")
    }
    pub fn iso_long_ms() -> Self {
        Self::iso_long("%F %T.%3f")
    }
    pub fn iso_long_us() -> Self {
        Self::iso_long("%F %T.%6f")
    }

    /// Format monotonic time `t`, given a consistent pair of current monotonic
    /// and wall clock times (`tm_format_time`). Yields `<error>` when the
    /// format is unusable.
    pub fn format(&self, t: Btime, now_mono: Btime, now_real: Btime) -> String {
        let mut out = String::new();
        TimeFormatter::new(self).push(t, now_mono, now_real, &mut out);
        out
    }
}

/// Many times in one format. Conversion of a time by the system is slow, but the most of
/// the text is the same during a second, so it is remembered from the second time on.
pub struct TimeFormatter {
    format: TimeFormat,
    near: Pieces,
    far: Option<Pieces>,
}

impl TimeFormatter {
    pub fn new(f: &TimeFormat) -> TimeFormatter {
        let far = f.fmt2.as_ref().filter(|_| !f.limit.is_zero());
        TimeFormatter { format: f.clone(), near: Pieces::new(&f.fmt1), far: far.map(|f| Pieces::new(f)) }
    }
    pub fn format(&self) -> &TimeFormat {
        &self.format
    }
    /// Append a time, see [`TimeFormat::format`].
    pub fn push(&mut self, t: Btime, now_mono: Btime, now_real: Btime, out: &mut String) {
        let dt = now_mono - t;
        let pieces = match &mut self.far {
            Some(far) if dt >= self.format.limit => far,
            _ => &mut self.near,
        };
        let start = out.len();
        if pieces.push(now_real - dt, out).is_none() || out.len() - start >= 32 {
            out.truncate(start);
            out.push_str("<error>");
        }
    }
}

/// Format wall clock time `t` in the local time zone (`tm_format_real_time`).
pub fn format_real_time(fmt: &str, t: Btime) -> Option<String> {
    let mut out = String::new();
    Pieces::new(fmt).push(t, &mut out)?;
    Some(out)
}

/// Seconds whose texts are remembered
const KEPT_SECONDS: usize = 64;

/// Format divided to parts for the library and fractions of a second between them.
struct Pieces {
    /// Format of the part and the number of digits after it.
    list: Vec<(String, usize)>,
    /// Texts of parts for some seconds, at the position given by the number.
    known: Vec<(i64, Vec<String>)>,
    is_used: bool,
}

impl Pieces {
    /// Find `%f` and `%<digit>f`.
    fn new(fmt: &str) -> Pieces {
        let (mut list, mut part) = (vec![], String::new());
        let mut it = fmt.chars().peekable();
        while let Some(c) = it.next() {
            part.push(c);
            if c != '%' {
                continue;
            }
            let digits = it.peek().and_then(|c| c.to_digit(10)).filter(|d| (1..=6).contains(d));
            let mut look = it.clone();
            if digits.is_some() {
                look.next();
            }
            if look.next() == Some('f') {
                part.pop();
                list.push((std::mem::take(&mut part), digits.unwrap_or(6) as usize));
                it = look;
            } else {
                // Also skips the second character of `%%`.
                part.extend(it.next());
            }
        }
        list.push((part, 0));
        Pieces { list, known: vec![], is_used: false }
    }
    /// Append a wall clock time. `None` when there is no text.
    fn push(&mut self, t: Btime, out: &mut String) -> Option<()> {
        let (secs, us) = (t.0.div_euclid(1_000_000), t.0.rem_euclid(1_000_000));
        let start = out.len();
        let fraction = |out: &mut String, digits: usize| {
            let mut unit = 100_000;
            for _ in 0..digits {
                out.push((b'0' + (us / unit % 10) as u8) as char);
                unit /= 10;
            }
        };
        if !std::mem::replace(&mut self.is_used, true) {
            for (fmt, digits) in &self.list {
                push_local_time(fmt, secs, out)?;
                fraction(out, *digits);
            }
        } else {
            let Pieces { list, known, .. } = self;
            for (text, (_, digits)) in texts(list, known, secs)?.iter().zip(list) {
                out.push_str(text);
                fraction(out, *digits);
            }
        }
        (out.len() > start).then_some(())
    }
}

/// Texts of all parts of a format in a second.
fn texts<'a>(list: &[(String, usize)], known: &'a mut Vec<(i64, Vec<String>)>, secs: i64) -> Option<&'a [String]> {
    if known.is_empty() {
        known.resize(KEPT_SECONDS, (0, vec![]));
    }
    let place = &mut known[secs.rem_euclid(KEPT_SECONDS as i64) as usize];
    if place.0 != secs || place.1.is_empty() {
        let texts = list.iter().map(|(fmt, _)| {
            let mut text = String::new();
            push_local_time(fmt, secs, &mut text).map(|_| text)
        });
        *place = (secs, texts.collect::<Option<_>>()?);
    }
    Some(&place.1)
}

/// `strftime` for the local time zone
fn push_local_time(fmt: &str, secs: i64, out: &mut String) -> Option<()> {
    if fmt.is_empty() {
        return Some(());
    }
    // Items as `%c` are much longer than their names.
    let size = 64 + 20 * fmt.len();
    let (mut short, mut long) = ([0u8; 256], vec![]);
    let buf = if size <= short.len() {
        &mut short[..]
    } else {
        long.resize(size, 0);
        &mut long[..]
    };
    let cfmt = std::ffi::CString::new(fmt).ok()?;
    let tm = local_time(secs as libc::time_t)?;
    // SAFETY: all pointers refer to live, properly sized objects.
    let n = unsafe { libc::strftime(buf.as_mut_ptr().cast(), buf.len(), cfmt.as_ptr(), &tm) };
    out.push_str(&String::from_utf8_lossy(&buf[..n]));
    Some(())
}

fn local_time(secs: libc::time_t) -> Option<libc::tm> {
    // SAFETY: `secs` and the result buffer are valid for the call.
    unsafe {
        let mut tm = std::mem::zeroed();
        (!libc::localtime_r(&secs, &mut tm).is_null()).then_some(tm)
    }
}

// When the clock goes back, mktime may pick either occurrence based on its previous call.
// Try the UTC offset from a day earlier, even if the DST flag didn't change. Only accept
// an earlier instant if it gives the same local date and time after mktime's normalization.
fn earlier_occurrence(t: libc::time_t, tm: &libc::tm) -> Option<libc::time_t> {
    let before = local_time(t.checked_sub(24 * 3600)?)?;
    let shift = before.tm_gmtoff - tm.tm_gmtoff;
    if shift <= 0 {
        return None;
    }
    let earlier = t.checked_sub(shift)?;
    let civil = |tm: &libc::tm| (tm.tm_year, tm.tm_yday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    (civil(&local_time(earlier)?) == civil(tm)).then_some(earlier)
}

/// Parse `YYYY-MM-DD[ HH:MM:SS[.frac]]` in local time (`tm_parse_time`). Fields
/// out of their usual range are carried over to the next one by `mktime`.
/// When a local time occurs twice, use the first occurrence.
pub fn parse_time(s: &str) -> Option<Btime> {
    let mut p = Scanner(s);
    let date = [p.int()?, p.after('-')?, p.after('-')?];
    let (mut clock, mut us) = ([0; 3], 0);
    if !p.0.is_empty() {
        clock = [p.int()?, p.after(':')?, p.after(':')?];
        if let Some(frac) = p.0.strip_prefix('.') {
            if !(1..=6).contains(&frac.len()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            us = frac.parse::<i64>().ok()? * 10i64.pow(6 - frac.len() as u32);
        } else if !p.0.is_empty() {
            return None;
        }
    }
    // SAFETY: `tm` is fully initialised before `mktime` reads it.
    let (t, tm) = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        tm.tm_year = date[0].checked_sub(1900)?;
        tm.tm_mon = date[1].checked_sub(1)?;
        tm.tm_mday = date[2];
        [tm.tm_hour, tm.tm_min, tm.tm_sec] = clock;
        // Let the library find out whether summer time applies.
        tm.tm_isdst = -1;
        (libc::mktime(&mut tm), tm)
    };
    let t = earlier_occurrence(t, &tm).unwrap_or(t);
    let t = Btime::secs(Some(t).filter(|t| (0..=1 << 40).contains(t))?) + Btime(us);
    // The epoch itself is reserved for "no time".
    (!t.is_zero()).then_some(t)
}

/// Reads numbers like `scanf`.
struct Scanner<'a>(&'a str);

impl Scanner<'_> {
    fn int(&mut self) -> Option<i32> {
        let s = self.0.trim_start();
        let sign = s.starts_with(['+', '-']) as usize;
        let len = sign + s[sign..].bytes().take_while(u8::is_ascii_digit).count();
        self.0 = &s[len..];
        s[..len].parse().ok()
    }
    /// Number following the separator.
    fn after(&mut self, sep: char) -> Option<i32> {
        self.0 = self.0.strip_prefix(sep)?;
        self.int()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `t_time` of `lib/printf_test.c`
    #[test]
    fn short_times() {
        for t in [0, 1, 0xffff, 0x1_0000, 0x1234_5678_9abc, (1 << 48) - 1] {
            assert_eq!(Btime::from(ShortTime::from(Btime(t))), Btime(t));
        }
        assert_eq!(Btime::from(ShortTime::from(Btime::INFINITY)), Btime((1 << 48) - 1));
        assert_eq!(Btime::from(ShortTime::from(Btime(-5))), Btime(0));
    }

    #[test]
    fn display() {
        let t = Btime(123_456_789);
        assert_eq!(format!("{t}"), "123.456");
        assert_eq!(format!("{t:2}"), "123.456");
        assert_eq!(format!("{t:8}"), " 123.456");
        assert_eq!(format!("{t:4.0}"), " 123");
        assert_eq!(format!("{t:8.4}"), "123.4567");
        assert_eq!(format!("{t:09.4}"), "0123.4567");
        assert_eq!(format!("{t:12.10}"), "  123.456789");
        assert_eq!(format!("{:8}", Btime::millis(123_004)), " 123.004");
        assert_eq!(Btime::millis(-1500).to_string(), "-1.500");
        assert_eq!(Btime(-1).to_string(), "-0.000");
    }

    /// Names of files are formatted too.
    #[test]
    fn long_formats() {
        let t = parse_time("2026-07-01 00:00:00").unwrap();
        let path = "/directory".repeat(100);
        assert_eq!(format_real_time(&format!("{path}/%F"), t), Some(format!("{path}/2026-07-01")));
        assert_eq!(format_real_time("", t), None);
    }

    #[test]
    fn parse_and_format_agree() {
        let same = |s: &str, fmt: &str| {
            let t = parse_time(s).unwrap();
            assert_eq!(format_real_time(fmt, t).unwrap(), s);
        };
        same("2026-12-24 10:20:30.250", "%F %T.%3f");
        same("2026-12-24 10:20:30.000012", "%F %T.%f");
        same("2026-07-01 00:00:00", "%F %T");
        same("2026-07-01", "%F");
        assert_eq!(parse_time("2026-12-24 10:20:30.5"), parse_time("2026-12-24  10:20:30.500000"));
        assert_eq!(parse_time("2026-13-01"), parse_time("2027-01-01"));
        for s in [
            "",
            "nonsense",
            "2026-12",
            "2026-12-24x",
            "2026-12-24 10:20",
            "2026-12-24 10:20:30.",
            "2026-12-24 10:20:30.1234567",
            "2026-12-24 10:20:30 x",
            "1960-01-01",
            "99999999999-01-01",
        ] {
            assert_eq!(parse_time(s), None, "{s}");
        }
    }

    #[test]
    fn local_time_after_other_dates() {
        let zones = [
            ("UTC0", 1_793_496_600, 1_790_818_200),
            ("JST-9", 1_793_464_200, 1_790_785_800),
            ("EST5EDT,M3.2.0,M11.1.0", 1_793_511_000, 1_790_832_600),
        ];
        // TZ affects the whole process. Run each sequence alone in a fresh copy of this test.
        if std::env::var_os("BIRD_TEST_LOCAL_TIME").is_none() {
            for (zone, ..) in zones {
                let out = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "time::tests::local_time_after_other_dates"])
                    .env("BIRD_TEST_LOCAL_TIME", "1")
                    .env("TZ", zone)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                    "{zone}: {out:?}"
                );
            }
            return;
        }
        let tz = std::env::var("TZ").unwrap();
        let (_, repeated, ordinary) = zones.into_iter().find(|&(zone, ..)| zone == tz).unwrap();
        for prior in ["2026-01-10 12:00:00", "2026-07-10 12:00:00", "2026-01-10 12:00:00"] {
            parse_time(prior).unwrap();
            for _ in 0..2 {
                assert_eq!(parse_time("2026-11-01 01:30:00"), Some(Btime::secs(repeated)), "{prior}");
            }
        }
        assert_eq!(parse_time("2026-10-01 01:30:00"), Some(Btime::secs(ordinary)));
    }

    #[test]
    fn fractions_in_formats() {
        let t = parse_time("2026-12-24 12:34:56.123456").unwrap();
        assert_eq!(format_real_time("%T.%3f|%f|%1f", t).unwrap(), "12:34:56.123|123456|1");
        assert_eq!(format_real_time("%3f", t).unwrap(), "123");
        // Not our conversions, left to strftime.
        assert_eq!(format_real_time("%%f %%3f", t).unwrap(), "%f %3f");
        let parts = |s| Pieces::new(s).list;
        assert_eq!(parts("%%f %%3f %7f %0f %"), [("%%f %%3f %7f %0f %".to_string(), 0)]);
    }

    /// Remembered texts are used only in their second.
    #[test]
    fn many_times() {
        let mut f = TimeFormatter::new(&TimeFormat::iso_short_ms());
        let (now, real) = (Btime::secs(200_000), parse_time("2026-12-24 12:00:00.5").unwrap());
        // All seconds of a day, also those with the same position
        for ms in [0, 1, 250, 500, 501, 999, 1000, 1499].into_iter().chain((0..90_000_000).step_by(7_777_777)) {
            for more in [0, KEPT_SECONDS as i64 * 1000, 64_000 * 7 + 3] {
                let t = now - Btime::millis(ms + more);
                let mut out = "x".to_string();
                f.push(t, now, real, &mut out);
                let wall = real - (now - t);
                let far = now - t >= Btime::secs(20 * 3600);
                let fmt = if far { "%F" } else { "%T.%3f" };
                assert_eq!(out[1..], format_real_time(fmt, wall).unwrap());
            }
        }
    }

    #[test]
    fn time_formats() {
        let (now, real) = (Btime::secs(100_000), parse_time("2026-12-24 12:00:00").unwrap());
        let ago = |f: TimeFormat, s: i64| f.format(now - Btime::secs(s), now, real);
        assert_eq!(ago(TimeFormat::iso_short_ms(), 60), "11:59:00.000");
        assert_eq!(ago(TimeFormat::iso_short_ms(), 20 * 3600), "2026-12-23");
        assert_eq!(ago(TimeFormat::iso_long_s(), 90_000), "2026-12-23 11:00:00");
        let text = |s: &'static str| TimeFormat { fmt1: s.into(), fmt2: None, limit: Btime::ZERO };
        assert_eq!(ago(text(""), 0), "<error>");
        assert_eq!(ago(text("%F %F %F %F"), 0), "<error>");
    }
}
