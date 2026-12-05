//! The UTF-16 environment block: `NAME=value` strings, each NUL-terminated,
//! then an empty string. Names compare case-insensitively; a set removes the
//! first entry of its name and appends the new one, as the loader's own
//! environment editor does.

/// Units of `=`, `%`.
const EQUALS: u16 = b'=' as u16;
const PERCENT: u16 = b'%' as u16;

/// One environment, entry order preserved.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Block { entries: Vec<Vec<u16>> }

impl Block {
    /// Entries of `units` up to the first empty string or the end; a
    /// trailing unterminated entry is kept. # C: O(units)
    pub fn parse(units: &[u16]) -> Self {
        let mut entries = Vec::new();
        for entry in units.split(|unit| *unit == 0) {
            if entry.is_empty() { break; }
            entries.push(entry.to_vec());
        }
        Self { entries }
    }

    /// The block with both terminators; an empty environment is two NULs.
    /// # C: O(entries)
    pub fn encode(&self) -> Vec<u16> {
        let mut units = Vec::new();
        for entry in &self.entries { units.extend_from_slice(entry); units.push(0); }
        if units.is_empty() { units.push(0); }
        units.push(0);
        units
    }

    /// Value of `name`. An entry matches when it starts with `name` followed
    /// by `=`, so an empty name finds a `=C:`-style entry. # C: O(entries)
    pub fn get(&self, name: &[u16]) -> Option<&[u16]> { self.position(name).map(|index| &self.entries[index][name.len() + 1..]) }

    /// Replace `name` (or with `None` remove it). # C: O(entries)
    pub fn set(&mut self, name: &[u16], value: Option<&[u16]>) {
        if let Some(index) = self.position(name) { self.entries.remove(index); }
        let Some(value) = value else { return };
        let mut entry = Vec::with_capacity(name.len() + 1 + value.len());
        entry.extend_from_slice(name); entry.push(EQUALS); entry.extend_from_slice(value);
        self.entries.push(entry);
    }

    /// `%NAME%` references resolved against the current entries: an unknown
    /// name stays literal with its `%`s, an unterminated reference is copied
    /// as it stands. # C: O(source × entries)
    pub fn expand(&self, mut source: &[u16]) -> Vec<u16> {
        let mut out = Vec::with_capacity(source.len());
        while !source.is_empty() {
            if source[0] != PERCENT {
                let len = source.iter().position(|unit| *unit == PERCENT).unwrap_or(source.len());
                out.extend_from_slice(&source[..len]); source = &source[len..];
                continue;
            }
            let Some(close) = source[1..].iter().position(|unit| *unit == PERCENT).map(|at| at + 1) else {
                out.extend_from_slice(source); break;
            };
            match self.get(&source[1..close]) {
                Some(value) => out.extend_from_slice(value),
                None => out.extend_from_slice(&source[..=close]),
            }
            source = &source[close + 1..];
        }
        out
    }

    /// # C: O(1)
    pub fn entries(&self) -> &[Vec<u16>] { &self.entries }

    fn position(&self, name: &[u16]) -> Option<usize> {
        self.entries.iter().position(|entry| entry.len() > name.len() && entry[name.len()] == EQUALS && same_name(&entry[..name.len()], name))
    }
}

/// Case-insensitive name comparison, unit by unit.
fn same_name(a: &[u16], b: &[u16]) -> bool { a.iter().zip(b).all(|(x, y)| upper(*x) == upper(*y)) }

fn upper(unit: u16) -> u16 {
    let Some(ch) = char::from_u32(u32::from(unit)) else { return unit };
    let mut upper = ch.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(single), None) if (single as u32) <= u32::from(u16::MAX) => single as u16,
        _ => unit,
    }
}
