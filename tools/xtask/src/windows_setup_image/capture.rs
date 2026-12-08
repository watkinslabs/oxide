//! The captured archive (`tar`, GNU or POSIX format, numeric owners) as one
//! debugfs command list that recreates each entry in an image: directories,
//! regular files (contents extracted to a host directory), symlinks; a hard
//! link is written as a copy of its target. Owner, group and permission bits
//! are the archive's.
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const BLOCK: usize = 512;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const PERMISSIONS: u32 = 0o7777;

#[derive(Debug, Eq, PartialEq)]
enum Kind { Dir, File(PathBuf), Symlink(String) }

/// One recreated entry: absolute image path, permission bits, owners.
#[derive(Debug, Eq, PartialEq)]
struct Entry { path: String, mode: u32, uid: u32, gid: u32, kind: Kind }

/// Header fields carried by GNU long-name and POSIX extended records.
#[derive(Default)]
struct Pending { path: Option<String>, link: Option<String>, size: Option<u64>, uid: Option<u32>, gid: Option<u32> }

fn numeric(field: &[u8]) -> io::Result<u64> {
    // Base-256 (GNU): the high bit of the first byte marks a big-endian binary value.
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Ok(field[1..].iter().fold(u64::from(field[0] & 0x7f), |value, byte| (value << 8) | u64::from(*byte)));
    }
    let text: String = field.iter().take_while(|byte| **byte != 0).map(|byte| *byte as char).collect();
    let text = text.trim();
    if text.is_empty() { return Ok(0); }
    u64::from_str_radix(text, 8).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("bad tar number {text:?}")))
}

fn text(field: &[u8]) -> String { String::from_utf8_lossy(&field[..field.iter().position(|byte| *byte == 0).unwrap_or(field.len())]).into_owned() }

fn read_data(archive: &mut impl Read, size: u64) -> io::Result<Vec<u8>> {
    let mut data = vec![0u8; usize::try_from(size).map_err(|_| io::Error::other("tar record too large"))?];
    archive.read_exact(&mut data)?;
    skip(archive, padding(size))?;
    Ok(data)
}

fn padding(size: u64) -> u64 { (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64 }

fn skip(archive: &mut impl Read, count: u64) -> io::Result<()> {
    io::copy(&mut archive.take(count), &mut io::sink()).and_then(|copied| if copied == count { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) })
}

fn pax(data: &[u8], pending: &mut Pending) -> io::Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|byte| *byte == b' ').ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad pax record"))?;
        let length: usize = std::str::from_utf8(&rest[..space]).ok().and_then(|text| text.parse().ok()).filter(|length| *length > space && *length <= rest.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad pax length"))?;
        let record = String::from_utf8_lossy(&rest[space + 1..length - 1]).into_owned();
        if let Some((key, value)) = record.split_once('=') {
            match key {
                "path" => pending.path = Some(value.into()),
                "linkpath" => pending.link = Some(value.into()),
                "size" => pending.size = value.parse().ok(),
                "uid" => pending.uid = value.parse().ok(),
                "gid" => pending.gid = value.parse().ok(),
                _ => {}
            }
        }
        rest = &rest[length..];
    }
    Ok(())
}

/// Read `archive`, writing each regular file's contents under `contents`.
/// # C: O(archive bytes)
fn entries(archive: &mut impl Read, contents: &Path) -> io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut pending = Pending::default();
    let mut header = [0u8; BLOCK];
    loop {
        archive.read_exact(&mut header)?;
        if header.iter().all(|byte| *byte == 0) { return Ok(out); }
        let size = pending.size.take().map_or_else(|| numeric(&header[124..136]), Ok)?;
        let flag = header[156];
        match flag {
            b'L' => { pending.path = Some(text(&read_data(archive, size)?)); continue; }
            b'K' => { pending.link = Some(text(&read_data(archive, size)?)); continue; }
            b'x' => { pax(&read_data(archive, size)?, &mut pending)?; continue; }
            b'g' => { skip(archive, size + padding(size))?; continue; }
            _ => {}
        }
        let mut name = text(&header[0..100]);
        if &header[257..263] == b"ustar\0" { let prefix = text(&header[345..500]); if !prefix.is_empty() { name = format!("{prefix}/{name}"); } }
        let name = pending.path.take().unwrap_or(name);
        let link = pending.link.take().unwrap_or_else(|| text(&header[157..257]));
        let path = format!("/{}", name.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/'));
        if path.contains('"') || link.contains('"') { return Err(io::Error::new(io::ErrorKind::InvalidData, format!("quote in {path}"))); }
        let mode = numeric(&header[100..108])? as u32 & PERMISSIONS;
        let uid = pending.uid.take().map_or_else(|| numeric(&header[108..116]).map(|uid| uid as u32), Ok)?;
        let gid = pending.gid.take().map_or_else(|| numeric(&header[116..124]).map(|gid| gid as u32), Ok)?;
        let kind = match flag {
            b'0' | 0 | b'7' => {
                let host = contents.join(out.len().to_string());
                let mut file = BufWriter::new(File::create(&host)?);
                io::copy(&mut archive.take(size), &mut file).and_then(|copied| if copied == size { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) })?;
                file.flush()?;
                skip(archive, padding(size))?;
                files.insert(path.clone(), host.clone());
                Kind::File(host)
            }
            b'1' => {
                let target = format!("/{}", link.trim_start_matches("./").trim_start_matches('/'));
                Kind::File(files.get(&target).cloned().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("hard link {path} to unknown {target}")))?)
            }
            b'2' => Kind::Symlink(link),
            b'5' => Kind::Dir,
            other => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{path}: unsupported tar entry type {}", other as char))),
        };
        if path == "/" { continue; }
        out.push(Entry { path, mode, uid, gid, kind });
    }
}

/// The debugfs commands recreating `entries`; an existing file or link is
/// replaced, an existing directory keeps its contents. # C: O(entries)
fn commands(entries: &[Entry]) -> String {
    let mut out = String::new();
    for entry in entries {
        let path = &entry.path;
        let kind_bits = match &entry.kind {
            Kind::Dir => { out.push_str(&format!("mkdir \"{path}\"\n")); Some(S_IFDIR) }
            Kind::File(host) => { out.push_str(&format!("rm \"{path}\"\nwrite \"{}\" \"{path}\"\n", host.display())); Some(S_IFREG) }
            Kind::Symlink(target) => { out.push_str(&format!("rm \"{path}\"\nsymlink \"{path}\" \"{target}\"\n")); None }
        };
        if let Some(bits) = kind_bits { out.push_str(&format!("sif \"{path}\" mode 0{:o}\n", bits | entry.mode)); }
        out.push_str(&format!("sif \"{path}\" uid {}\nsif \"{path}\" gid {}\n", entry.uid, entry.gid));
    }
    out
}

/// Extract `archive` under `contents` and return the command list with the
/// number of entries it recreates. # C: O(archive bytes)
pub(super) fn plan(archive: &Path, contents: &Path) -> io::Result<(String, usize)> {
    fs::create_dir_all(contents)?;
    let entries = entries(&mut io::BufReader::new(File::open(archive)?), contents)?;
    Ok((commands(&entries), entries.len()))
}

#[cfg(test)]
#[path = "tests/capture.rs"]
mod tests;
