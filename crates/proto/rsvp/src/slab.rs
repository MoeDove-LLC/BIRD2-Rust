//! Values by numbers. The number of one which is gone is used again.

pub struct Slab<T> {
    list: Vec<Option<T>>,
    free: Vec<u32>,
}
impl<T> Default for Slab<T> {
    fn default() -> Slab<T> {
        Slab { list: vec![], free: vec![] }
    }
}
impl<T> Slab<T> {
    pub fn get(&self, n: u32) -> Option<&T> {
        self.list.get(n as usize)?.as_ref()
    }
    pub fn get_mut(&mut self, n: u32) -> Option<&mut T> {
        self.list.get_mut(n as usize)?.as_mut()
    }
    pub fn add(&mut self, value: T) -> u32 {
        match self.free.pop() {
            Some(n) => {
                self.list[n as usize] = Some(value);
                n
            }
            None => {
                self.list.push(Some(value));
                self.list.len() as u32 - 1
            }
        }
    }
    pub fn remove(&mut self, n: u32) -> Option<T> {
        let value = self.list.get_mut(n as usize)?.take()?;
        self.free.push(n);
        Some(value)
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.list.iter().enumerate().filter_map(|(n, v)| Some((n as u32, v.as_ref()?)))
    }
    pub fn numbers(&self) -> Vec<u32> {
        self.iter().map(|(n, _)| n).collect()
    }
}
