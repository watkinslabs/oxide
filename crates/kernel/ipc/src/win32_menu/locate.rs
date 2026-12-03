//! The one item lookup every by-position and by-command menu call shares.
//!
//! A command search walks the whole menu tree depth first: each popup's
//! submenu is searched before the popup item itself is considered, and a popup
//! whose own identifier matches answers only when nothing below it does. The
//! answer names the menu that holds the item, which is the menu a removal,
//! an update or an insertion before that item then acts on.
use alloc::vec::Vec;
use super::{MenuError, MenuId, MenuManager, MF_BYPOSITION};

/// One menu on the search path: where its walk stands, whether that item's
/// submenu is being searched, and the popup it would fall back to.
struct Frame { menu: MenuId, index: usize, descended: bool, fallback: Option<usize> }

impl MenuManager {
    /// The menu and position of the item `id` names under `flags`.
    ///
    /// The search path is bounded by the number of live menus: a longer path
    /// repeats a menu, so it is a cycle and is not followed further.
    /// # C: O(items reachable from `menu`)
    pub fn locate(&self, menu: MenuId, id: u32, flags: u32) -> Result<(MenuId, usize), MenuError> {
        let root = self.items(menu).ok_or(MenuError::NoSuchMenu)?;
        if flags & MF_BYPOSITION != 0 {
            return if (id as usize) < root.len() { Ok((menu, id as usize)) } else { Err(MenuError::NoSuchItem) };
        }
        let mut path = Vec::new();
        path.push(Frame { menu, index: 0, descended: false, fallback: None });
        while let Some(frame) = path.last_mut() {
            let items = self.items(frame.menu).unwrap_or(&[]);
            let Some(item) = items.get(frame.index) else {
                let Some(done) = path.pop() else { break; };
                if let Some(position) = done.fallback { return Ok((done.menu, position)); }
                continue;
            };
            match item.submenu {
                Some(raw) if !frame.descended => {
                    frame.descended = true;
                    let child = MenuId::from_raw(raw).filter(|child| self.contains(*child));
                    if let Some(child) = child.filter(|_| path.len() < self.menus.len()) {
                        path.push(Frame { menu: child, index: 0, descended: false, fallback: None });
                    }
                }
                Some(_) => {
                    if item.id == id { frame.fallback = Some(frame.index); }
                    frame.index += 1;
                    frame.descended = false;
                }
                None if item.id == id => return Ok((frame.menu, frame.index)),
                None => frame.index += 1,
            }
        }
        Err(MenuError::NoSuchItem)
    }

    /// Insert before the item `id` names, in the menu that holds it; a miss,
    /// a position past the end included, appends to `menu` itself. Answers the
    /// holder and the position the new item took. # C: O(items reachable from `menu`)
    pub fn insert_before(&mut self, menu: MenuId, id: u32, flags: u32, item: super::MenuItem) -> Result<(MenuId, usize), MenuError> {
        let (holder, position) = match self.locate(menu, id, flags) {
            Ok(found) => found,
            Err(MenuError::NoSuchItem) => (menu, self.count(menu)?),
            Err(error) => return Err(error),
        };
        self.insert(holder, position, item)?;
        Ok((holder, position))
    }

    fn items(&self, menu: MenuId) -> Option<&[super::MenuItem]> {
        self.menus.iter().find(|(candidate, _)| *candidate == menu).map(|(_, record)| record.items.as_slice())
    }
}

#[cfg(test)]
#[path = "tests/locate.rs"]
mod tests;
