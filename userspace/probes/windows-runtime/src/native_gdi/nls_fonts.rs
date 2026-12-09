//! Code-page font defaults (`31ge§12`): the bitmap font files and face
//! substitutes each ANSI/OEM code page pair installs, written to the
//! registry by the font owner when the code pages or the resolution change,
//! exactly the values every later load reads back.
use super::font_init::{FontRegistry, HARDWARE_FONTS, SUBSTITUTES, WIN9X_FONTS, WINE_FONTS, WINNT_FONTS};

pub(super) const CP_UTF8: u32 = 65001;
const REG_DWORD: u32 = 4;
/// The resolution at or below which the 96-dpi sans serif file applies.
const SSERIF_96_LIMIT: u32 = 108;

/// One code page pair's files and substitutes.
pub(super) struct FontDefaults {
    pub ansi: u32, pub oem: u32,
    pub oem_font: &'static str, pub fixed: &'static str, pub system: &'static str,
    pub courier: &'static str, pub serif: &'static str, pub small: &'static str,
    pub sserif_96: &'static str, pub sserif_120: &'static str,
    pub shelldlg: &'static str, pub tmsrmn: &'static str,
    /// `Fixedsys,0` .. `Tms Rmn,0` substitutes, in that order, when the code
    /// page maps the charset-0 names to its own charset.
    pub charset_names: Option<[&'static str; 8]>,
    /// Localized Arial, Courier New and Times New Roman names.
    pub localized: Option<[(&'static str, &'static str); 3]>,
}

const fn simple(ansi: u32, oem: u32, files: [&'static str; 8], shelldlg: &'static str, tmsrmn: &'static str) -> FontDefaults {
    FontDefaults { ansi, oem, oem_font: files[0], fixed: files[1], system: files[2], courier: files[3], serif: files[4],
        small: files[5], sserif_96: files[6], sserif_120: files[7], shelldlg, tmsrmn, charset_names: None, localized: None }
}

const fn charset(ansi: u32, oem: u32, files: [&'static str; 8], shelldlg: &'static str, tmsrmn: &'static str,
    names: [&'static str; 8], localized: Option<[(&'static str, &'static str); 3]>) -> FontDefaults {
    FontDefaults { charset_names: Some(names), localized, ..simple(ansi, oem, files, shelldlg, tmsrmn) }
}

/// Value names of the eight charset substitutes.
const CHARSET_NAMES: [&str; 8] = ["Fixedsys,0", "System,0", "Courier,0", "MS Serif,0", "Small Fonts,0", "MS Sans Serif,0", "Helv,0", "Tms Rmn,0"];

macro_rules! names { ($cs:literal) => { [concat!("Fixedsys,", $cs), concat!("System,", $cs), concat!("Courier New,", $cs),
    concat!("MS Serif,", $cs), concat!("Small Fonts,", $cs), concat!("MS Sans Serif,", $cs), concat!("MS Sans Serif,", $cs),
    concat!("MS Serif,", $cs)] } }
macro_rules! local { ($tag:literal, $cs:literal) => { Some([(concat!("Arial ", $tag, ",0"), concat!("Arial,", $cs)),
    (concat!("Courier New ", $tag, ",0"), concat!("Courier New,", $cs)), (concat!("Times New Roman ", $tag, ",0"), concat!("Times New Roman,", $cs))]) } }

const LATIN: [&str; 8] = ["vgaoem.fon", "vgafix.fon", "vgasys.fon", "coure.fon", "serife.fon", "smalle.fon", "sserife.fon", "sseriff.fon"];
const LATIN_850: [&str; 8] = ["vga850.fon", "vgafix.fon", "vgasys.fon", "coure.fon", "serife.fon", "smalle.fon", "sserife.fon", "sseriff.fon"];

pub(super) const DEFAULTS: [FontDefaults; 16] = [
    simple(1252, 437, LATIN, "Tahoma", "Times New Roman"),
    simple(1252, 850, LATIN_850, "Tahoma", "Times New Roman"),
    simple(CP_UTF8, CP_UTF8, LATIN_850, "Tahoma", "Times New Roman"),
    charset(1250, 852, ["vga852.fon", "vgafixe.fon", "vgasyse.fon", "couree.fon", "serifee.fon", "smallee.fon", "sserifee.fon", "sseriffe.fon"],
        "Tahoma", "Times New Roman", names!("238"), local!("CE", "238")),
    charset(1251, 866, ["vga866.fon", "vgafixr.fon", "vgasysr.fon", "courer.fon", "serifer.fon", "smaller.fon", "sserifer.fon", "sseriffr.fon"],
        "Tahoma", "Times New Roman", names!("204"), local!("Cyr", "204")),
    charset(1253, 737, ["vga869.fon", "vgafixg.fon", "vgasysg.fon", "coureg.fon", "serifeg.fon", "smalleg.fon", "sserifeg.fon", "sseriffg.fon"],
        "Tahoma", "Times New Roman", names!("161"), local!("Greek", "161")),
    charset(1254, 857, ["vga857.fon", "vgafixt.fon", "vgasyst.fon", "couret.fon", "serifet.fon", "smallet.fon", "sserifet.fon", "sserifft.fon"],
        "Tahoma", "Times New Roman", names!("162"), local!("Tur", "162")),
    charset(1255, 862, ["vgaoem.fon", "vgaf1255.fon", "vgas1255.fon", "coue1255.fon", "sere1255.fon", "smae1255.fon", "ssee1255.fon", "ssef1255.fon"],
        "Tahoma", "Times New Roman", names!("177"), None),
    charset(1256, 720, ["vgaoem.fon", "vgaf1256.fon", "vgas1256.fon", "coue1256.fon", "sere1256.fon", "smae1256.fon", "ssee1256.fon", "ssef1256.fon"],
        "Microsoft Sans Serif", "Times New Roman", names!("178"), None),
    charset(1257, 775, ["vga775.fon", "vgaf1257.fon", "vgas1257.fon", "coue1257.fon", "sere1257.fon", "smae1257.fon", "ssee1257.fon", "ssef1257.fon"],
        "Tahoma", "Times New Roman", names!("186"), local!("Baltic", "186")),
    simple(1258, 1258, LATIN_850, "Tahoma", "Times New Roman"),
    simple(874, 874, ["vga850.fon", "vgaf874.fon", "vgas874.fon", "coure.fon", "serife.fon", "smalle.fon", "ssee874.fon", "ssef874.fon"], "Tahoma", "Times New Roman"),
    simple(932, 932, ["vga932.fon", "jvgafix.fon", "jvgasys.fon", "coure.fon", "serife.fon", "jsmalle.fon", "sserife.fon", "sseriff.fon"], "MS UI Gothic", "MS Serif"),
    simple(936, 936, ["vga936.fon", "svgafix.fon", "svgasys.fon", "coure.fon", "serife.fon", "smalle.fon", "sserife.fon", "sseriff.fon"], "SimSun", "NSimSun"),
    simple(949, 949, ["vga949.fon", "hvgafix.fon", "hvgasys.fon", "coure.fon", "serife.fon", "smalle.fon", "sserife.fon", "sseriff.fon"], "Gulim", "Batang"),
    simple(950, 950, ["vga950.fon", "cvgafix.fon", "cvgasys.fon", "coure.fon", "serife.fon", "smalle.fon", "sserife.fon", "sseriff.fon"], "PMingLiU", "MingLiU"),
];

/// Bring the registry's code-page font values up to date: nothing when the
/// recorded code pages and resolution already match; otherwise the record,
/// the system bitmap files and the sans serif files, and (on a code page
/// change only) the substitutes, removing other code pages' localized
/// names. # C: O(DEFAULTS)
pub(super) fn update<R: FontRegistry>(registry: &mut R, ansi: u32, oem: u32, dpi: u32) {
    let pages = format!("{ansi},{oem}");
    let recorded_dpi = registry.value(WINE_FONTS, "LogPixels").filter(|(kind, data)| *kind == REG_DWORD && data.len() == 4)
        .map(|(_, data)| u32::from_le_bytes([data[0], data[1], data[2], data[3]]));
    let recorded = registry.string(WINE_FONTS, "Codepages");
    let pages_match = recorded.as_deref() == Some(pages.as_str());
    if pages_match && recorded_dpi == Some(dpi) { return; }
    registry.set_string(WINE_FONTS, "Codepages", &pages);
    registry.set_dword(WINE_FONTS, "LogPixels", dpi);
    for entry in &DEFAULTS {
        if entry.ansi != ansi || entry.oem != oem {
            if let Some(localized) = &entry.localized { for (from, _) in localized { registry.delete(SUBSTITUTES, from); } }
            continue;
        }
        registry.set_string(HARDWARE_FONTS, "OEMFONT.FON", entry.oem_font);
        registry.set_string(HARDWARE_FONTS, "FIXEDFON.FON", entry.fixed);
        registry.set_string(HARDWARE_FONTS, "FONTS.FON", entry.system);
        let sserif = if dpi <= SSERIF_96_LIMIT { entry.sserif_96 } else { entry.sserif_120 };
        for key in [WINNT_FONTS, WIN9X_FONTS] {
            for (name, value) in [("Courier", entry.courier), ("MS Serif", entry.serif), ("MS Sans Serif", sserif), ("Small Fonts", entry.small)] {
                registry.set_string(key, name, value);
            }
        }
        if pages_match { continue; }
        registry.set_string(SUBSTITUTES, "MS Shell Dlg", entry.shelldlg);
        registry.set_string(SUBSTITUTES, "Tms Rmn", entry.tmsrmn);
        for (index, name) in CHARSET_NAMES.iter().enumerate() {
            match entry.charset_names { Some(values) => registry.set_string(SUBSTITUTES, name, values[index]), None => registry.delete(SUBSTITUTES, name) }
        }
        if let Some(localized) = &entry.localized { for (from, to) in localized { registry.set_string(SUBSTITUTES, from, to); } }
    }
}
