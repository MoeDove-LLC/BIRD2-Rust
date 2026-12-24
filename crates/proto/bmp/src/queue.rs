//! Data waiting for transmission.

use std::collections::VecDeque;

/// Usual size of one part.
const PART: usize = 1 << 16;

/// Messages joined to larger parts, which are passed to the socket one by one.
#[derive(Default)]
pub struct Queue {
    parts: VecDeque<Vec<u8>>,
    length: usize,
    /// Kept to be used again.
    spare: Option<Vec<u8>>,
}

impl Queue {
    pub fn push(&mut self, message: &[u8]) {
        self.length += message.len();
        match self.parts.back_mut() {
            Some(p) if p.len() + message.len() <= PART => p.extend_from_slice(message),
            _ => {
                let mut p = self.spare.take().unwrap_or_else(|| Vec::with_capacity(PART));
                p.extend_from_slice(message);
                self.parts.push_back(p);
            }
        }
    }
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        let p = self.parts.pop_front()?;
        self.length -= p.len();
        Some(p)
    }
    pub fn recycle(&mut self, mut part: Vec<u8>) {
        part.clear();
        self.spare = Some(part);
    }
    /// Number of octets.
    pub fn len(&self) -> usize {
        self.length
    }
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
    pub fn clear(&mut self) {
        *self = Queue::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_and_length() {
        let mut q = Queue::default();
        let messages: Vec<Vec<u8>> =
            (0..200u32).map(|i| vec![i as u8; (i * 997 % 70_000) as usize]).collect();
        let total = messages.concat();
        messages.iter().for_each(|m| q.push(m));
        assert_eq!(q.len(), total.len());
        let mut out = vec![];
        while let Some(p) = q.pop() {
            out.extend_from_slice(&p);
            q.recycle(p);
            assert_eq!(q.len(), total.len() - out.len());
        }
        assert!(q.is_empty() && out == total);
    }
}
