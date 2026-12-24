//! Time values and formatting (`lib/timer.[ch]`, `lib/strtoul.c` excluded).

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
        Btime::clock(libc::CLOCK_MONOTONIC)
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
        Btime(ts.tv_sec as i64 * 1_000_000 + ts.tv_nsec as i64 / 1000)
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
        let neg = if self.0 < 0 { "-" } else { "" };
        let v = self.0.unsigned_abs();
        let (s, us) = (v / 1_000_000, v % 1_000_000);
        let text = if prec == 0 {
            format!("{neg}{s}")
        } else {
            format!("{neg}{s}.{:0w$}", us / 10u64.pow(6 - prec), w = prec as usize)
        };
        match f.width() {
            Some(w) => write!(f, "{text:>w$}"),
            None => f.write_str(&text),
        }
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
    pub fmt1: String,
    /// Used instead of `fmt1` for times further away than `limit`.
    pub fmt2: Option<String>,
    pub limit: Btime,
}

impl TimeFormat {
    fn iso(short: bool, frac: &str) -> TimeFormat {
        if short {
            TimeFormat { fmt1: format!("%T{frac}"), fmt2: Some("%F".into()), limit: Btime::secs(20 * 3600) }
        } else {
            TimeFormat { fmt1: format!("%F %T{frac}"), fmt2: None, limit: Btime::ZERO }
        }
    }
    pub fn iso_short_s() -> Self {
        Self::iso(true, "")
    }
    pub fn iso_short_ms() -> Self {
        Self::iso(true, ".%3f")
    }
    pub fn iso_short_us() -> Self {
        Self::iso(true, ".%6f")
    }
    pub fn iso_long_s() -> Self {
        Self::iso(false, "")
    }
    pub fn iso_long_ms() -> Self {
        Self::iso(false, ".%3f")
    }
    pub fn iso_long_us() -> Self {
        Self::iso(false, ".%6f")
    }

    /// Format monotonic time `t`, given a consistent pair of current monotonic
    /// and wall clock times (`tm_format_time`). Yields `<error>` when the
    /// format is unusable.
    pub fn format(&self, t: Btime, now_mono: Btime, now_real: Btime) -> String {
        let dt = now_mono - t;
        let rt = now_real - dt;
        let v1 = self.limit.is_zero() || dt < self.limit;
        let fmt = if v1 { &self.fmt1 } else { self.fmt2.as_ref().unwrap_or(&self.fmt1) };
        format_real_time(fmt, rt).filter(|s| s.len() < 32).unwrap_or_else(|| "<error>".into())
    }
}

/// Format wall clock time `t` in the local time zone (`tm_format_real_time`).
pub fn format_real_time(fmt: &str, t: Btime) -> Option<String> {
    let (secs, us) = (t.0.div_euclid(1_000_000), t.0.rem_euclid(1_000_000));
    let fmt = expand_fraction(fmt, us);
    let cfmt = std::ffi::CString::new(fmt).ok()?;
    let secs = secs as libc::time_t;
    let mut buf = [0u8; 256];
    // SAFETY: all pointers refer to live, properly sized objects, and
    // `localtime_r` fills `tm` before `strftime` reads it.
    let n = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return None;
        }
        libc::strftime(buf.as_mut_ptr().cast(), buf.len(), cfmt.as_ptr(), &tm)
    };
    (n > 0).then(|| String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// Replace `%f` and `%<digit>f` by the fraction of a second.
fn expand_fraction(fmt: &str, us: i64) -> String {
    let mut out = String::with_capacity(fmt.len() + 8);
    let mut it = fmt.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let digit = it.peek().and_then(|c| c.to_digit(10));
        let mut look = it.clone();
        if digit.is_some() {
            look.next();
        }
        if look.next() == Some('f') {
            let n = digit.unwrap_or(6).clamp(1, 6) as usize;
            out.push_str(&format!("{us:06}")[..n]);
            it = look;
        } else {
            out.push('%');
            if let Some(c) = it.next() {
                out.push(c);
            }
        }
    }
    out
}

/// Parse `YYYY-MM-DD[ HH:MM:SS[.frac]]` in local time (`tm_parse_time`).
pub fn parse_time(s: &str) -> Option<Btime> {
    let (date, clock) = match s.split_once(' ') {
        Some((d, c)) => (d, Some(c)),
        None => (s, None),
    };
    let num = |s: &str| -> Option<i32> {
        (!s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
    };
    let mut d = date.split('-');
    let (y, m, day) = (num(d.next()?)?, num(d.next()?)?, num(d.next()?)?);
    if d.next().is_some() {
        return None;
    }
    let (mut hh, mut mm, mut ss, mut us) = (0, 0, 0, 0i64);
    if let Some(c) = clock {
        let mut c = c.split(':');
        hh = num(c.next()?)?;
        mm = num(c.next()?)?;
        if let Some(sec) = c.next() {
            let (sec, frac) = sec.split_once('.').map_or((sec, None), |(a, b)| (a, Some(b)));
            ss = num(sec)?;
            if let Some(f) = frac {
                if f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                us = f.parse::<i64>().ok()? * 10i64.pow(6 - f.len() as u32);
            }
        }
        if c.next().is_some() {
            return None;
        }
    }
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // SAFETY: `tm` is fully initialised before `mktime` reads it.
    let t = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        tm.tm_year = y - 1900;
        tm.tm_mon = m - 1;
        tm.tm_mday = day;
        tm.tm_hour = hh;
        tm.tm_min = mm;
        tm.tm_sec = ss;
        tm.tm_isdst = -1;
        libc::mktime(&mut tm)
    };
    (t != -1).then(|| Btime(t as i64 * 1_000_000 + us))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        assert_eq!(Btime::millis(1500).to_string(), "1.500");
        assert_eq!(format!("{:.0}", Btime::millis(1500)), "1");
        assert_eq!(format!("{:8}", Btime::millis(1500)), "   1.500");
    }

    #[test]
    fn parse_and_format_agree() {
        let t = parse_time("2026-12-24 10:20:30.25").unwrap();
        assert_eq!(format_real_time("%F %T.%3f", t).unwrap(), "2026-12-24 10:20:30.250");
        assert_eq!(parse_time("2026-13-01"), None);
        assert_eq!(parse_time("nonsense"), None);
    }
}
