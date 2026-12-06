use std::fs;

use super::super::icon_fixture::{decode, dib, group, pe, RT_GROUP_ICON, RT_ICON};
use super::super::icon_image::{encode_rgba, to_png};
use super::super::icon_resources::program_icon;
use super::*;

const SIZES: [u32; 4] = [16, 32, 48, 256];
const OPAQUE_RED: u32 = 0xffff_0000;

/// 48-px 32-bpp image whose alpha is the column index times four.
fn alpha48() -> Vec<u8> { dib(48, 32, &[], |x, _| (x * 4) << 24 | 0x0000_ff00, |_, _| false) }
/// 48-px 8-bpp image, all palette entry 1 (blue).
fn paletted48() -> Vec<u8> { dib(48, 8, &[[0, 0, 0, 0], [0xff, 0, 0, 0]], |_, _| 1, |_, _| false) }
/// 32-px 4-bpp image, left half masked by the AND bitmap.
fn masked32() -> Vec<u8> { dib(32, 4, &[[0, 0, 0, 0], [0, 0, 0xff, 0]], |_, _| 1, |x, _| x < 16) }
/// 256-px PNG entry.
fn png256() -> Vec<u8> { encode_rgba(256, 256, &vec![0x7f; 256 * 256 * 4]) }

/// The program icon: group 1 holds the full set, group 2 a single 16-px icon.
fn program() -> Vec<u8> {
    let icons = vec![(1, paletted48()), (2, alpha48()), (3, masked32()), (4, png256()), (5, dib(20, 32, &[], |_, _| OPAQUE_RED, |_, _| false)), (6, dib(16, 32, &[], |_, _| OPAQUE_RED, |_, _| false))];
    let groups = vec![(1, group(&[(48, 8, 1), (48, 32, 2), (32, 4, 3), (0, 32, 4), (20, 32, 5)])), (2, group(&[(16, 32, 6)]))];
    pe(&[(RT_ICON, icons), (RT_GROUP_ICON, groups)])
}

/// The first group in resource order is the program icon, each entry its named image.
#[test]
fn program_icon_is_the_first_group_with_each_named_image() {
    let images = program_icon(&program()).unwrap();
    assert_eq!(images.iter().map(|image| image.bits).collect::<Vec<_>>(), [8, 32, 4, 32, 32]);
    assert_eq!(images[1].data, alpha48());
    assert_eq!(images[3].data, png256());
    assert!(program_icon(b"MZ fixture app").is_none(), "an image without resources has no icon");
    assert!(program_icon(&pe(&[(RT_ICON, vec![(1, alpha48())])])).is_none(), "icon images without a group are no program icon");
}

/// A 32-bpp bitmap keeps its own alpha; a 4-bpp bitmap takes the AND mask;
/// a 32-bpp bitmap whose alpha is all zero takes the AND mask too.
#[test]
fn bitmap_entries_convert_to_rgba_pngs_with_alpha() {
    let (w, h, rgba) = decode(&to_png(&alpha48()).unwrap().bytes);
    assert_eq!((w, h), (48, 48));
    assert_eq!(&rgba[..4], &[0, 0xff, 0, 0]);
    assert_eq!(&rgba[47 * 4..48 * 4], &[0, 0xff, 0, 188]);
    let (w, _, rgba) = decode(&to_png(&masked32()).unwrap().bytes);
    assert_eq!(w, 32);
    assert_eq!(&rgba[..4], &[0, 0, 0, 0], "masked pixel is transparent black");
    assert_eq!(&rgba[16 * 4..17 * 4], &[0xff, 0, 0, 0xff], "unmasked pixel is its palette colour, opaque");
    let flat = dib(16, 32, &[], |_, _| 0x0012_3456, |x, y| x == 0 && y == 0);
    let (_, _, rgba) = decode(&to_png(&flat).unwrap().bytes);
    assert_eq!((&rgba[..4], &rgba[4..8]), (&[0u8, 0, 0, 0][..], &[0x12u8, 0x34, 0x56, 0xff][..]));
    // Bottom-up storage: row 0 of the display is the last stored row.
    let (_, _, rgba) = decode(&to_png(&dib(16, 8, &[[0, 0, 0, 0], [0xff, 0xff, 0xff, 0]], |_, y| u32::from(y == 0), |_, _| false)).unwrap().bytes);
    assert_eq!((&rgba[..4], &rgba[16 * 4..16 * 4 + 4]), (&[0xffu8, 0xff, 0xff, 0xff][..], &[0u8, 0, 0, 0xff][..]));
    assert_eq!(to_png(&png256()).unwrap().bytes, png256(), "a PNG entry is kept byte for byte");
}

/// Per theme size the deepest entry; sizes the theme lacks are skipped.
#[test]
fn theme_pngs_take_the_deepest_entry_of_each_theme_size() {
    let pngs = theme_pngs(&program(), &SIZES);
    assert_eq!(pngs.iter().map(|png| png.width).collect::<Vec<_>>(), [32, 48, 256]);
    let (_, _, rgba) = decode(&pngs[1].bytes);
    assert_eq!(&rgba[47 * 4..48 * 4], &[0, 0xff, 0, 188], "the 32-bpp entry, not the 8-bpp one");
    assert!(theme_pngs(b"MZ fixture app", &SIZES).is_empty());
}

#[test]
fn application_sizes_are_the_square_apps_directories_of_the_index() {
    let index = "[Icon Theme]\nDirectories=48x48/apps,16x16/apps\n[48x48/apps]\nSize=48\n[48x48@2/apps]\nSize=48\nScale=2\n[16x16/apps]\nSize=16\n[16x16/actions]\nSize=16\n[scalable/apps]\n[24x32/apps]\n";
    assert_eq!(apps_sizes(index), [16, 48]);
}

/// A program with an icon gets theme PNGs and an `Icon=` naming them; one
/// without keeps its entry unchanged and adds nothing.
#[test]
fn entry_names_its_icon_only_when_the_program_carries_one() {
    let dir = std::env::temp_dir().join(format!("oxide-icons-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut theme = Theme::at(dir.join("hicolor"), SIZES.to_vec());
    let text = "[Desktop Entry]\nType=Application\nName=Fixture\n";
    let named = theme.entry_icon(text, "oxide-fixture", &program()).unwrap();
    assert_eq!(named, format!("{text}Icon=oxide-fixture\n"));
    assert_eq!(theme.added(), ["32x32/apps/oxide-fixture.png", "48x48/apps/oxide-fixture.png", "256x256/apps/oxide-fixture.png"]);
    for (rel, side) in [("32x32/apps/oxide-fixture.png", 32), ("48x48/apps/oxide-fixture.png", 48), ("256x256/apps/oxide-fixture.png", 256)] {
        let (w, h, _) = decode(&fs::read(dir.join("hicolor").join(rel)).unwrap());
        assert_eq!((w, h), (side, side), "{rel}");
    }
    assert_eq!(theme.entry_icon(text, "oxide-plain", b"MZ fixture app").unwrap(), text);
    assert_eq!(theme.added().len(), 3, "no icon, no theme file");
    fs::remove_dir_all(&dir).unwrap();
}

/// The rebuilt cache stages after every icon and indexes the new name.
#[test]
fn rebuild_indexes_added_icons_in_the_theme_cache() {
    if std::process::Command::new("gtk-update-icon-cache").arg("--help").output().is_err() { eprintln!("gtk-update-icon-cache absent: skipping"); return; }
    let dir = std::env::temp_dir().join(format!("oxide-icon-cache-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let root = dir.join("hicolor");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("index.theme"), "[Icon Theme]\nName=Hicolor\nDirectories=48x48/apps\n\n[48x48/apps]\nSize=48\nContext=Applications\nType=Threshold\n").unwrap();
    let mut theme = Theme::at(root.clone(), apps_sizes(&fs::read_to_string(root.join("index.theme")).unwrap()));
    assert!(theme.rebuild().unwrap().is_empty(), "nothing added stages nothing");
    theme.entry_icon("", "oxide-cached", &program()).unwrap();
    let staged = theme.rebuild().unwrap();
    assert_eq!(staged.iter().map(|(_, path)| path.as_str()).collect::<Vec<_>>(), ["/usr/share/icons/hicolor/48x48/apps/oxide-cached.png", "/usr/share/icons/hicolor/icon-theme.cache"]);
    let cache = fs::read(root.join(CACHE)).unwrap();
    assert!(cache.windows(b"oxide-cached".len()).any(|w| w == b"oxide-cached"), "cache names the icon");
    fs::remove_dir_all(&dir).unwrap();
}

/// Real program images when `OXIDE_ICON_PROBE_DIR` names a directory of
/// them: each one's theme PNGs land in `OXIDE_ICON_PROBE_OUT` for inspection.
#[test]
fn probe_real_program_icons_when_asked() {
    let (Some(input), Some(out)) = (std::env::var_os("OXIDE_ICON_PROBE_DIR"), std::env::var_os("OXIDE_ICON_PROBE_OUT")) else { return };
    let mut theme = Theme::at(std::path::PathBuf::from(out), vec![16, 22, 24, 32, 36, 48, 64, 72, 96, 128, 192, 256, 512]);
    let mut names: Vec<_> = fs::read_dir(input).unwrap().map(|entry| entry.unwrap().path()).collect();
    names.sort();
    for path in names {
        let id = path.file_stem().unwrap().to_string_lossy().to_ascii_lowercase();
        let named = theme.entry_icon("", &id, &fs::read(&path).unwrap()).unwrap();
        let sizes: Vec<&str> = theme.added().iter().filter(|rel| rel.ends_with(&format!("/{id}.png"))).map(|rel| rel.split('/').next().unwrap()).collect();
        eprintln!("icon-probe {id}: {} sizes={sizes:?}", if named.is_empty() { "NO ICON" } else { "icon" });
    }
}

/// Loading reads the image's theme index; committing writes each icon and a
/// cache that names it into the image, root-owned and world-readable.
#[test]
fn commit_stages_icons_and_the_rebuilt_cache_into_the_image() {
    use std::process::Command;
    if Command::new("gtk-update-icon-cache").arg("--help").output().is_err() || Command::new("mkfs.ext4").arg("-V").output().is_err() { eprintln!("tools absent: skipping"); return; }
    let dir = std::env::temp_dir().join(format!("oxide-icon-image-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let image = dir.join("root.img");
    fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
    assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
    let index = dir.join("index.theme");
    fs::write(&index, "[Icon Theme]\nName=Hicolor\nDirectories=48x48/apps\n\n[48x48/apps]\nSize=48\nContext=Applications\nType=Threshold\n").unwrap();
    let mut bare = Theme::load(&image).unwrap();
    assert_eq!(bare.entry_icon("", "oxide-bare", &program()).unwrap(), "", "an image without the theme names no icon");
    bare.commit(&image).unwrap();
    let mut request = String::new();
    for part in ["/usr", "/usr/share", "/usr/share/icons", THEME_DIR] { request.push_str(&format!("mkdir {part}\n")); }
    request.push_str(&format!("write {} {THEME_DIR}/index.theme\n", index.display()));
    fs::write(dir.join("setup.debugfs"), request).unwrap();
    assert!(Command::new("debugfs").arg("-w").arg("-f").arg(dir.join("setup.debugfs")).arg(&image).output().unwrap().status.success());
    let mut theme = Theme::load(&image).unwrap();
    assert_eq!(theme.entry_icon("", "oxide-staged", &program()).unwrap(), "Icon=oxide-staged\n");
    theme.commit(&image).unwrap();
    for (path, out) in [(format!("{THEME_DIR}/48x48/apps/oxide-staged.png"), dir.join("icon.png")), (format!("{THEME_DIR}/{CACHE}"), dir.join("cache"))] {
        assert!(Command::new("debugfs").arg("-R").arg(format!("dump {path} {}", out.display())).arg(&image).output().unwrap().status.success());
        let stat = String::from_utf8_lossy(&Command::new("debugfs").arg("-R").arg(format!("stat {path}")).arg(&image).output().unwrap().stdout).into_owned();
        assert!(stat.contains("Type: regular") && stat.contains("Mode:  0644"), "{path}: {stat}");
    }
    assert_eq!(decode(&fs::read(dir.join("icon.png")).unwrap()).0, 48);
    let cache = fs::read(dir.join("cache")).unwrap();
    assert!(cache.windows(b"oxide-staged".len()).any(|w| w == b"oxide-staged"), "the staged cache names the icon");
    fs::remove_dir_all(&dir).unwrap();
}
