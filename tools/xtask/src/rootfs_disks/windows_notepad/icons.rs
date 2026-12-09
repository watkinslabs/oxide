//! Program icons in the image's icon theme, as a Windows menu builder
//! installs them: the program's icon group (`icon_resources.rs`), for each
//! distinct size the entry of the greatest bit depth (the later on a tie),
//! written as a PNG (`icon_image.rs`) into the theme's `<N>x<N>/apps`
//! directory named by the desktop entry, which then names it in `Icon=`.
//! Only sizes the theme's index lists as application directories are
//! written; a program with no usable icon gets no `Icon=` line. After every
//! icon is in place the theme cache is rebuilt, as a package post-install
//! step does: a theme with a current cache is read through the cache alone.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::icon_image::{to_png, Png};
use super::icon_resources::program_icon;

pub(super) const THEME_DIR: &str = "/usr/share/icons/hicolor";
const INDEX: &str = "index.theme";
pub(super) const CACHE: &str = "icon-theme.cache";
/// Host scratch the theme is copied to and its cache rebuilt in.
const WORK_DIR: &str = "target/smoke/icon-theme";
const APPS_CONTEXT: &str = "/apps]";
const PNG_MODE: &str = "0100644";
/// Bit depth a PNG entry ranks with when its group entry declares none.
const PNG_RANK_BITS: u16 = 32;
/// `BITMAPINFOHEADER.biBitCount`, a bitmap entry's rank when its group entry declares none.
const DIB_BITS_AT: usize = 14;

/// Square sizes of the index's `[<N>x<N>/apps]` directories, ascending.
/// # C: O(index)
pub(super) fn apps_sizes(index: &str) -> Vec<u32> {
    let mut sizes: Vec<u32> = index.lines().filter_map(|line| {
        let dir = line.trim().strip_prefix('[')?.strip_suffix(APPS_CONTEXT)?;
        let (w, h) = dir.split_once('x')?;
        (w == h).then(|| w.parse().ok()).flatten()
    }).collect();
    sizes.sort_unstable();
    sizes.dedup();
    sizes
}

/// One PNG per theme size the program's icon group offers, ascending by
/// size: per size the greatest declared bit depth, the later entry on a tie.
/// # C: O(icon bytes)
pub(super) fn theme_pngs(pe: &[u8], sizes: &[u32]) -> Vec<Png> {
    let mut best: Vec<(u16, Png)> = Vec::new();
    for image in program_icon(pe).unwrap_or_default() {
        let Some(png) = to_png(&image.data) else { continue };
        if png.width != png.height || !sizes.contains(&png.width) { continue; }
        let stored = if image.data == png.bytes { Some(PNG_RANK_BITS) } else { image.data.get(DIB_BITS_AT..DIB_BITS_AT + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) };
        let rank = if image.bits != 0 { image.bits } else { stored.unwrap_or(0) };
        match best.iter_mut().find(|(_, have)| have.width == png.width) {
            Some(slot) if rank >= slot.0 => *slot = (rank, png),
            Some(_) => {}
            None => best.push((rank, png)),
        }
    }
    best.sort_by_key(|(_, png)| png.width);
    best.into_iter().map(|(_, png)| png).collect()
}

/// `text` (a one-group desktop entry) naming icon `id`. # C: O(text)
pub(super) fn with_icon(text: &str, id: &str) -> String { format!("{text}Icon={id}\n") }

/// The image's icon theme, copied to the host, and the icons added to it.
pub(super) struct Theme { root: PathBuf, sizes: Vec<u32>, added: Vec<String> }

impl Theme {
    /// Copy the image's theme to host scratch and read its sizes; an image
    /// without the theme yields one with no sizes.
    /// # C: O(theme files)
    pub(super) fn load(image: &Path) -> Result<Self, u8> {
        let work = Path::new(WORK_DIR);
        let _ = fs::remove_dir_all(work);
        fs::create_dir_all(work).map_err(|_| 1u8)?;
        // A read-only dump: ownership changes fail as an unprivileged host user.
        let _ = Command::new("debugfs").args(["-R", &format!("rdump {THEME_DIR} {}", work.display())]).arg(image).stdout(Stdio::null()).stderr(Stdio::null()).status();
        let root = work.join(Path::new(THEME_DIR).file_name().ok_or(2u8)?);
        // An image without the theme has no size an icon could be found at: entries name none.
        let Ok(index) = fs::read_to_string(root.join(INDEX)) else { eprintln!("xtask rootfs: the image has no {THEME_DIR}/{INDEX}: application entries name no icon"); return Ok(Self::at(root, Vec::new())) };
        Ok(Self::at(root, apps_sizes(&index)))
    }

    /// A theme rooted at host directory `root` with application `sizes`. # C: O(1)
    pub(super) fn at(root: PathBuf, sizes: Vec<u32>) -> Self { Self { root, sizes, added: Vec::new() } }

    /// Count theme-relative icons another writer already placed in the
    /// image as added, so the cache rebuild covers them. # C: O(icons)
    pub(super) fn adopt(&mut self, rels: &[String]) { for rel in rels { if !self.added.contains(rel) { self.added.push(rel.clone()); } } }
    /// Theme-relative paths of the icons added so far.
    pub(super) fn added(&self) -> &[String] { &self.added }

    /// Write `pe`'s program icon as theme icon `id`; `text` with `Icon=id`
    /// when at least one size was written, else `text` unchanged.
    /// # C: O(icon bytes)
    pub(super) fn entry_icon(&mut self, text: &str, id: &str, pe: &[u8]) -> Result<String, u8> {
        let pngs = theme_pngs(pe, &self.sizes);
        for png in &pngs {
            let rel = format!("{0}x{0}/apps/{id}.png", png.width);
            let path = self.root.join(&rel);
            fs::create_dir_all(path.parent().ok_or(2u8)?).map_err(|_| 1u8)?;
            fs::write(&path, &png.bytes).map_err(|_| 1u8)?;
            if !self.added.contains(&rel) { self.added.push(rel); }
        }
        Ok(if pngs.is_empty() { text.to_string() } else { with_icon(text, id) })
    }

    /// Rebuild the theme cache over the added icons; return `(host file,
    /// image path)` of each icon, then the cache. Nothing added stages nothing.
    /// # C: O(theme files)
    pub(super) fn rebuild(&self) -> Result<Vec<(PathBuf, String)>, u8> {
        if self.added.is_empty() { return Ok(Vec::new()); }
        match Command::new("gtk-update-icon-cache").args(["--force", "--quiet"]).arg(&self.root).status() {
            Ok(status) if status.success() => {}
            _ => { eprintln!("xtask rootfs: gtk-update-icon-cache failed for {}", self.root.display()); return Err(2); }
        }
        Ok(self.added.iter().map(String::as_str).chain([CACHE]).map(|rel| (self.root.join(rel), format!("{THEME_DIR}/{rel}"))).collect())
    }

    /// Stage every added icon, then the rebuilt cache, into `image`.
    /// # C: O(theme files + debugfs writes)
    pub(super) fn commit(&self, image: &Path) -> Result<(), u8> {
        for (host, path) in self.rebuild()? {
            if let Some((dir, _)) = path.rsplit_once('/') { if let Some((size, _)) = dir.rsplit_once('/') { super::mkdir(image, size)?; } super::mkdir(image, dir)?; }
            super::stage_file(image, &host, &path, "application icon", PNG_MODE)?;
        }
        if !self.added().is_empty() { eprintln!("xtask rootfs: installed {} application icon images into {THEME_DIR}", self.added().len()); }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/icons.rs"]
mod tests;
