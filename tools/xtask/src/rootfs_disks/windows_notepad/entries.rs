//! Desktop entries of the runtime's own programs (`31e§1`): one per shipped
//! program, running the program's own file in the system folder, each naming
//! the icon its module carries; the handler a file manager opens a Windows
//! executable with; and the default list naming that handler. No launcher,
//! wrapper or binfmt_misc rule: a PE is a native executable.
use std::fs;
use std::path::{Path, PathBuf};

use super::icons::Theme;
use super::tree::Tree;

pub(super) const DESKTOP_DIR: &str = "/usr/share/applications";
/// `(file, name, comment, program, categories)`.
pub(super) const DESKTOP_ENTRIES: &[(&str, &str, &str, &str, &str)] = &[
    ("oxide-notepad.desktop", "Oxide Notepad", "Edit text with Windows Notepad", "notepad.exe", "Utility;TextEditor;"),
    ("oxide-wordpad.desktop", "Oxide WordPad", "Edit documents with Windows WordPad", "wordpad.exe", "Office;WordProcessor;"),
    ("oxide-winemine.desktop", "Oxide Minesweeper", "Play Windows Minesweeper", "winemine.exe", "Game;LogicGame;"),
    ("oxide-regedit.desktop", "Oxide Registry Editor", "Browse the Windows registry", "regedit.exe", "System;"),
    ("oxide-winecfg.desktop", "Oxide Wine Configuration", "Configure the Windows runtime", "winecfg.exe", "Settings;System;"),
    ("oxide-winefile.desktop", "Oxide File Manager", "Browse files with the Windows file manager", "winefile.exe", "System;FileManager;"),
    ("oxide-taskmgr.desktop", "Oxide Task Manager", "Show Windows processes and performance", "taskmgr.exe", "System;Monitor;"),
];
/// The handler a file manager opens a Windows executable with: the PE MIME
/// type, executed as the file itself (the kernel runs PE natively, `31e§1`).
/// A desktop entry's `Exec` must start with a program the desktop library
/// can find, so the file is handed to `env`, which execs it unchanged.
pub(super) const PE_HANDLER_FILE: &str = "oxide-windows-executable.desktop";
pub(super) const PE_MIME_TYPE: &str = "application/x-ms-dos-executable";
/// System-wide default applications list: read before every distribution
/// list under the data directories, so its default for the PE type wins.
pub(super) const DEFAULT_LIST: &str = "/etc/xdg/mimeapps.list";
const MODE: u32 = 0o644;

/// One entry's text: `Exec` names the program file, `Path` the system folder.
/// # C: O(entry)
pub(super) fn desktop_entry(name: &str, comment: &str, program: &str, categories: &str) -> String {
    format!("[Desktop Entry]\nType=Application\nName={name}\nComment={comment}\nExec={}/{program}\nPath={}\nTerminal=false\nCategories={categories}\n",
        winlayout::SYSTEM32, winlayout::SYSTEM32)
}

/// # C: O(1)
pub(super) fn pe_handler_entry() -> String {
    format!("[Desktop Entry]\nType=Application\nName=Windows Program\nComment=Run a Windows program\nExec=env %f\nMimeType={PE_MIME_TYPE};\nNoDisplay=true\nTerminal=false\n")
}

/// # C: O(1)
pub(super) fn default_list() -> String { format!("[Default Applications]\n{PE_MIME_TYPE}={PE_HANDLER_FILE};\n") }

/// Add the entries, each with the icon its program in host catalog
/// `catalog` carries, written into `theme`. # C: O(entries · module bytes)
pub(super) fn add(tree: &mut Tree, catalog: &Path, theme: &mut Theme, work: &Path) -> Result<(), u8> {
    fs::create_dir_all(work).map_err(|_| 1u8)?;
    let mut entries = Vec::new();
    for (file, name, comment, program, categories) in DESKTOP_ENTRIES {
        let text = desktop_entry(name, comment, program, categories);
        let Ok(pe) = fs::read(catalog.join(program)) else { eprintln!("xtask windows-runtime: {program} absent from the catalog: {file} names no icon"); entries.push((*file, text)); continue };
        entries.push((*file, theme.entry_icon(&text, file.trim_end_matches(super::apps::DESKTOP_SUFFIX), &pe)?));
    }
    entries.push((PE_HANDLER_FILE, pe_handler_entry()));
    for (file, text) in entries {
        let path: PathBuf = work.join(file);
        fs::write(&path, text).map_err(|_| 1u8)?;
        tree.file(&format!("{DESKTOP_DIR}/{file}"), path, MODE);
    }
    let list = work.join("mimeapps.list");
    fs::write(&list, default_list()).map_err(|_| 1u8)?;
    tree.file(DEFAULT_LIST, list, MODE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each entry runs a program file in the system folder; nothing names a
    /// launcher or wrapper.
    #[test]
    fn desktop_entries_exec_each_programs_own_file_in_the_system_folder() {
        for (_, name, comment, program, categories) in DESKTOP_ENTRIES {
            let text = desktop_entry(name, comment, program, categories);
            let exec = text.lines().find_map(|line| line.strip_prefix("Exec=")).unwrap();
            assert_eq!(exec, format!("/windows/c/windows/system32/{program}"));
            assert!(program.ends_with(".exe") && !exec.contains(' '), "{exec}");
            assert!(text.contains("\nPath=/windows/c/windows/system32\n") && text.contains("\nTerminal=false\n"));
        }
        assert!(DESKTOP_ENTRIES.iter().any(|(file, ..)| *file == "oxide-notepad.desktop"));
    }

    /// A file manager opens a `.exe` by executing the file itself: the
    /// entry claims the PE MIME type and passes only the file to `env`, and
    /// the shipped default list names it for that type.
    #[test]
    fn the_pe_handler_executes_the_opened_file_itself_and_is_the_default() {
        let text = pe_handler_entry();
        assert!(text.contains("\nMimeType=application/x-ms-dos-executable;\n"));
        assert_eq!(text.lines().find_map(|line| line.strip_prefix("Exec=")), Some("env %f"));
        assert!(text.contains("\nNoDisplay=true\n"));
        assert!(!text.contains("notepad") && !text.contains("windows-exec"));
        assert_eq!(default_list(), "[Default Applications]\napplication/x-ms-dos-executable=oxide-windows-executable.desktop;\n");
        assert_eq!(DEFAULT_LIST, "/etc/xdg/mimeapps.list");
    }
}
