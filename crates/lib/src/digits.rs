//! Quick formatting of numbers and addresses. Long listings consist of them, and
//! formatting by the standard library takes several times longer.

/// Short ASCII text without allocated memory. What does not fit is left out.
pub struct Short<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Short<N> {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Short { buf: [0; N], len: 0 }
    }
    /// Append an ASCII character.
    #[inline]
    pub fn push(&mut self, c: u8) {
        if let Some(b) = self.buf.get_mut(self.len) {
            *b = c;
            self.len += 1;
        }
    }
    /// Append a decimal number.
    pub fn push_num(&mut self, n: u32) {
        self.push_digits::<10, 10>(n);
    }
    /// Append a hexadecimal number without leading zeros.
    pub fn push_hex(&mut self, n: u32) {
        self.push_digits::<16, 8>(n);
    }
    #[inline]
    fn push_digits<const BASE: u32, const MAX: usize>(&mut self, mut n: u32) {
        let (mut digits, mut first) = ([0; MAX], MAX);
        loop {
            first -= 1;
            digits[first] = b"0123456789abcdef"[(n % BASE) as usize];
            n /= BASE;
            if n == 0 {
                break;
            }
        }
        digits[first..].iter().for_each(|d| self.push(*d));
    }
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

/// Append a decimal number.
pub fn push_num(out: &mut String, n: u32) {
    let mut s = Short::<10>::new();
    s.push_num(n);
    out.push_str(s.as_str());
}

/// Append spaces until the text which begins at `start` has the given width, counted in
/// characters.
pub fn pad(out: &mut String, start: usize, width: usize) {
    let len = out[start..].chars().count();
    (len..width).for_each(|_| out.push(' '));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        for n in [0, 1, 9, 10, 99, 100, 255, 65535, 1 << 20, u32::MAX - 1, u32::MAX] {
            let (mut s, mut x) = (Short::<10>::new(), Short::<8>::new());
            s.push_num(n);
            x.push_hex(n);
            assert_eq!((s.as_str(), x.as_str()), (&*n.to_string(), &*format!("{n:x}")));
        }
        let mut s = Short::<3>::new();
        s.push_num(1234);
        assert_eq!(s.as_str(), "123");
    }

    #[test]
    fn padding() {
        let mut out = "left ab".to_string();
        pad(&mut out, 5, 4);
        assert_eq!(out, "left ab  ");
        pad(&mut out, 5, 3);
        assert_eq!(out, "left ab  ");
    }
}
