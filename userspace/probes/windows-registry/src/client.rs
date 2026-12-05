use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use syscall::registry_wire;

use crate::{Error, KeyHandle, KeyInfo, Name, NameStr, Request, Response, Root, Value, ValueType};

/// Native Linux socket client for one canonical registry service session.
pub struct Client { stream: UnixStream }

impl Client {
    /// Connect to a registryd Unix endpoint. # C: O(1)
    pub fn connect(path: &Path) -> io::Result<Self> { Ok(Self { stream: UnixStream::connect(path)? }) }

    /// Speak the registry protocol over an already-connected session. # C: O(1)
    pub fn from_stream(stream: UnixStream) -> Self { Self { stream } }

    /// Release the session's stream with no request outstanding. # C: O(1)
    pub fn into_stream(self) -> UnixStream { self.stream }

    /// Send one request and receive exactly one response. # C: O(request bytes)
    pub fn execute(&mut self, request: Request) -> io::Result<Response> {
        let frame = encode_request(&request).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid registry request"))?;
        if frame.len() > u32::MAX as usize { return Err(io::Error::new(io::ErrorKind::InvalidInput, "registry request too large")); }
        self.stream.write_all(&(frame.len() as u32).to_le_bytes())?; self.stream.write_all(&frame)?; self.stream.flush()?;
        let mut length = [0u8; 4]; self.stream.read_exact(&mut length)?; let length = u32::from_le_bytes(length) as usize;
        if length == 0 || length > super::MAX_FRAME { return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid registry response length")); }
        let mut response = vec![0u8; length]; self.stream.read_exact(&mut response)?; decode_response(&response).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid registry response"))
    }

    /// Open a key from a Windows UTF-16 subkey string with `access`. # C: O(name length)
    pub fn open_utf16(&mut self, root: Root, subkey: &[u16], access: u32) -> io::Result<Response> {
        self.follow(Request::Open { root, subkey: utf16_text(subkey).map_err(invalid_input)?, access, options: 0 })
    }

    /// Create a key from a Windows UTF-16 subkey string with `access`. # C: O(name length)
    pub fn create_utf16(&mut self, root: Root, subkey: &[u16], access: u32) -> io::Result<Response> {
        self.follow(Request::Create { root, subkey: utf16_text(subkey).map_err(invalid_input)?, options: 0, access, security: None, class: Name::new() })
    }

    /// Open a key relative to an existing Windows handle with `access`. # C: O(name length)
    pub fn open_relative_utf16(&mut self, key: KeyHandle, subkey: &[u16], access: u32) -> io::Result<Response> {
        self.follow(Request::OpenRelative { key, subkey: utf16_text(subkey).map_err(invalid_input)?, access, options: 0 })
    }

    /// Create a key relative to an existing Windows handle with `access`. # C: O(name length)
    pub fn create_relative_utf16(&mut self, key: KeyHandle, subkey: &[u16], access: u32) -> io::Result<Response> {
        self.follow(Request::CreateRelative { key, subkey: utf16_text(subkey).map_err(invalid_input)?, options: 0, access, security: None, class: Name::new() })
    }

    /// `RegCreateKeyEx`'s create: the whole name in one create, and when an
    /// intermediate key is missing, each element in turn below the last
    /// (intermediates closed), as the service creates only a name's last
    /// element. The descriptor and class go to the last element.
    /// # C: O(depth) exchanges
    pub fn create_path(&mut self, request: Request) -> io::Result<Response> {
        let first = self.follow(request.clone())?;
        if first != Response::Failure(Error::MissingKey) { return Ok(first); }
        let (mut parent, subkey, options, access, security, class) = match request {
            Request::Create { root, subkey, options, access, security, class } => (Err(root), subkey, options, access, security, class),
            Request::CreateRelative { key, subkey, options, access, security, class } => (Ok(key), subkey, options, access, security, class),
            _ => return Ok(first),
        };
        let elements: Vec<&NameStr> = subkey.split_separator().filter(|element| !element.is_empty()).collect();
        let mut response = first;
        for (index, element) in elements.iter().enumerate() {
            let last = index + 1 == elements.len();
            let (options, security, class) = if last { (options, security.clone(), class.clone()) } else { (options & !registry_wire::REG_OPTION_CREATE_LINK, None, Name::new()) };
            let subkey = (*element).to_owned();
            response = self.follow(match parent {
                Err(root) => Request::Create { root, subkey, options, access, security, class },
                Ok(key) => Request::CreateRelative { key, subkey, options, access, security, class },
            })?;
            let (Response::Handle { handle, .. } | Response::Created { handle, .. }) = response else { break };
            if let Ok(previous) = parent { if index != 0 { let _ = self.execute(Request::Close { key: previous }); } }
            parent = Ok(handle);
        }
        Ok(response)
    }

    /// Execute an open or create, resolving each link it crosses as the
    /// absolute name the link names followed by the rest of the request's
    /// name; more than `MAX_REPARSE` links refuse the name. # C: O(links × request)
    pub fn follow(&mut self, mut request: Request) -> io::Result<Response> {
        for _ in 0..=MAX_REPARSE {
            let response = self.execute(request.clone())?;
            let Response::Reparse { target, rest } = response else { return Ok(response) };
            let name = if rest.is_empty() { target } else { let mut name = target; name.push_separator(); name.push(&rest); name };
            // The caller's own hive is the one its credentials name.
            // SAFETY: geteuid/getegid read the calling process's credentials and cannot fail.
            let own = unsafe { ntsec::Subject::from_unix(libc::geteuid(), libc::getegid(), &[]) }.user.to_string();
            let (root, subkey) = match syscall::registry_path::classify_absolute(&name, &own) { Ok(found) => found, Err(_) => return Ok(Response::Failure(Error::MissingKey)) };
            let Some(root) = Root::from_code(root) else { return Ok(Response::Failure(Error::MissingKey)) };
            request = match request {
                Request::Open { access, options, .. } | Request::OpenRelative { access, options, .. } => Request::Open { root, subkey, access, options },
                Request::Create { options, access, security, class, .. } | Request::CreateRelative { options, access, security, class, .. } => Request::Create { root, subkey, options, access, security, class },
                _ => return Ok(Response::Failure(Error::InvalidPath)),
            };
        }
        Ok(Response::Failure(Error::InvalidPath))
    }

    /// Rename an open key through the canonical registry owner. # C: O(subtree)
    pub fn rename_utf16(&mut self, key: KeyHandle, name: &[u16]) -> io::Result<Response> {
        self.execute(Request::Rename { key, name: utf16_text(name).map_err(invalid_input)? })
    }

    /// Query a value whose name is supplied in Windows UTF-16. # C: O(name length)
    pub fn query_utf16(&mut self, key: KeyHandle, name: &[u16]) -> io::Result<Response> {
        self.execute(Request::Query { key, name: utf16_text(name).map_err(invalid_input)? })
    }

    /// Set a value whose name is supplied in Windows UTF-16. # C: O(name length)
    pub fn set_utf16(&mut self, key: KeyHandle, name: &[u16], value: Value) -> io::Result<Response> {
        self.execute(Request::Set { key, name: utf16_text(name).map_err(invalid_input)?, value })
    }

    /// Delete a value whose name is supplied in Windows UTF-16. # C: O(name length)
    pub fn delete_utf16(&mut self, key: KeyHandle, name: &[u16]) -> io::Result<Response> {
        self.execute(Request::DeleteValue { key, name: utf16_text(name).map_err(invalid_input)? })
    }

    /// Enumerate child keys through a Windows UTF-16-compatible session. # C: O(response bytes)
    pub fn enum_keys(&mut self, key: KeyHandle) -> io::Result<Response> { self.execute(Request::EnumKeys { key }) }

    /// Enumerate typed values through a Windows-compatible session. # C: O(response bytes)
    pub fn enum_values(&mut self, key: KeyHandle) -> io::Result<Response> { self.execute(Request::EnumValues { key }) }

    /// Query key metadata through the canonical registry service. # C: O(response bytes)
    pub fn query_key(&mut self, key: KeyHandle) -> io::Result<Response> { self.execute(Request::QueryKey { key }) }

    /// Flush one open key through the canonical registry session. # C: O(1)
    pub fn flush(&mut self, key: KeyHandle) -> io::Result<Response> { self.execute(Request::Flush { key }) }
}

fn invalid_input(_: Error) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, "invalid UTF-16 registry name") }
/// One terminated Windows string as a name; any units before the
/// terminator, unpaired surrogates included, are kept. # C: O(units)
pub(crate) fn utf16_text(units: &[u16]) -> Result<Name, Error> {
    let length = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
    if units[length..].iter().any(|unit| *unit != 0) { return Err(Error::InvalidPath); }
    Ok(Name::from_utf16(&units[..length]))
}

fn encode_request(request: &Request) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    match request {
        Request::Open { root, subkey, access, options } => { out.extend_from_slice(&[registry_wire::OPEN, root_code(*root)]); put_text(&mut out, subkey)?; put_u32(&mut out, *access); put_u32(&mut out, *options); }
        Request::Create { root, subkey, options, access, security, class } => { out.extend_from_slice(&[registry_wire::CREATE, root_code(*root)]); put_text(&mut out, subkey)?; put_u32(&mut out, *options); put_u32(&mut out, *access); put_bytes(&mut out, security.as_deref().unwrap_or_default())?; put_text(&mut out, class)?; }
        Request::OpenRelative { key, subkey, access, options } => { out.push(registry_wire::OPEN_RELATIVE); put_u64(&mut out, key.raw()); put_text(&mut out, subkey)?; put_u32(&mut out, *access); put_u32(&mut out, *options); }
        Request::CreateRelative { key, subkey, options, access, security, class } => { out.push(registry_wire::CREATE_RELATIVE); put_u64(&mut out, key.raw()); put_text(&mut out, subkey)?; put_u32(&mut out, *options); put_u32(&mut out, *access); put_bytes(&mut out, security.as_deref().unwrap_or_default())?; put_text(&mut out, class)?; }
        Request::Rename { key, name } => { out.push(10); put_u64(&mut out, key.raw()); put_text(&mut out, name)?; }
        Request::Set { key, name, value } => { out.push(3); put_u64(&mut out, key.raw()); put_text(&mut out, name)?; put_u32(&mut out, value.kind.raw()); put_bytes(&mut out, &value.data)?; }
        Request::DeleteValue { key, name } => { out.push(registry_wire::DELETE_VALUE); put_u64(&mut out, key.raw()); put_text(&mut out, name)?; }
        Request::DeleteKey { key } => { out.push(registry_wire::DELETE_KEY); put_u64(&mut out, key.raw()); }
        Request::Query { key, name } => { out.push(4); put_u64(&mut out, key.raw()); put_text(&mut out, name)?; }
        Request::Close { key } => { out.push(5); put_u64(&mut out, key.raw()); }
        Request::EnumKeys { key } => { out.push(6); put_u64(&mut out, key.raw()); }
        Request::EnumValues { key } => { out.push(7); put_u64(&mut out, key.raw()); }
        Request::QueryKey { key } => { out.push(registry_wire::QUERY_KEY); put_u64(&mut out, key.raw()); }
        Request::Flush { key } => { out.push(11); put_u64(&mut out, key.raw()); }
        Request::SaveHive { key } => { out.push(registry_wire::SAVE_HIVE); put_u64(&mut out, key.raw()); }
        Request::LoadHive { root, subkey, bytes } => { out.push(registry_wire::LOAD_HIVE_ROOT); out.push(root_code(*root)); put_text(&mut out, subkey)?; put_bytes(&mut out, bytes)?; }
        Request::LoadHiveRelative { key, subkey, bytes } => { out.push(registry_wire::LOAD_HIVE_RELATIVE); put_u64(&mut out, key.raw()); put_text(&mut out, subkey)?; put_bytes(&mut out, bytes)?; }
        Request::QueryPath { key } => { out.push(registry_wire::QUERY_PATH); put_u64(&mut out, key.raw()); }
        Request::Subscribe { key, filter, subtree } => { out.push(registry_wire::SUBSCRIBE); put_u64(&mut out, key.raw()); put_u64(&mut out, *filter); out.push(*subtree as u8); }
        Request::NotifyToken => out.push(registry_wire::NOTIFY_TOKEN),
        Request::NotifyAttach { token } => { out.push(registry_wire::NOTIFY_ATTACH); put_u64(&mut out, *token); }
        Request::Unsubscribe { subscription } => { out.push(registry_wire::UNSUBSCRIBE); put_u64(&mut out, *subscription); }
        Request::QuerySecurity { key, info } => { out.push(registry_wire::QUERY_SECURITY); put_u64(&mut out, key.raw()); put_u32(&mut out, *info); }
        Request::SetSecurity { key, info, descriptor } => { out.push(registry_wire::SET_SECURITY); put_u64(&mut out, key.raw()); put_u32(&mut out, *info); put_bytes(&mut out, descriptor)?; }
        Request::Unload { root, subkey } => { out.extend_from_slice(&[registry_wire::UNLOAD_ROOT, root_code(*root)]); put_text(&mut out, subkey)?; }
        Request::UnloadRelative { key, subkey } => { out.push(registry_wire::UNLOAD_RELATIVE); put_u64(&mut out, key.raw()); put_text(&mut out, subkey)?; }
        Request::SetWriteTime { key, time } => { out.push(registry_wire::SET_WRITE_TIME); put_u64(&mut out, key.raw()); put_u64(&mut out, *time); }
        Request::Restore { key, bytes } => { out.push(registry_wire::RESTORE); put_u64(&mut out, key.raw()); put_bytes(&mut out, bytes)?; }
        Request::As { subject, request } => { out.push(registry_wire::AS_SUBJECT); put_bytes(&mut out, &subject.encode().ok_or(Error::InvalidFile)?)?; put_bytes(&mut out, &encode_request(request)?)?; }
    } Ok(out)
}

fn decode_response(frame: &[u8]) -> Result<Response, Error> {
    let Some(&code) = frame.first() else { return Err(Error::InvalidFile) };
    let response = match code {
        0 if frame.len() == 1 => Response::Success,
        registry_wire::RESPONSE_HANDLE if frame.len() == 13 => Response::Handle { handle: KeyHandle(u64::from_le_bytes(frame[1..9].try_into().unwrap())), granted: u32::from_le_bytes(frame[9..13].try_into().unwrap()) },
        registry_wire::RESPONSE_CREATED if frame.len() == 14 && frame[9] <= 1 => Response::Created { handle: KeyHandle(u64::from_le_bytes(frame[1..9].try_into().unwrap())), created: frame[9] == 1, granted: u32::from_le_bytes(frame[10..14].try_into().unwrap()) },
        2 => { let mut at = 1; let kind = ValueType::decode(take_u32(frame, &mut at).ok_or(Error::InvalidFile)?).ok_or(Error::InvalidFile)?; Response::Value(Value { kind, data: take_bytes(frame, &mut at)?.to_vec() }) },
        registry_wire::RESPONSE_FAILURE if frame.len() == 2 => Response::Failure(crate::wire::error_from_code(frame[1]).ok_or(Error::InvalidFile)?),
        registry_wire::RESPONSE_KEYS => { let mut at = 1; let count = take_u32(frame, &mut at).ok_or(Error::InvalidFile)? as usize; if count > super::MAX_RECORDS as usize { return Err(Error::InvalidFile); } let mut keys = Vec::with_capacity(count); for _ in 0..count { keys.push(take_text(frame, &mut at)?); } if at != frame.len() { return Err(Error::InvalidFile); } Response::Keys(keys) },
        registry_wire::RESPONSE_VALUES => { let mut at = 1; let count = take_u32(frame, &mut at).ok_or(Error::InvalidFile)? as usize; if count > super::MAX_RECORDS as usize { return Err(Error::InvalidFile); } let mut values = Vec::with_capacity(count); for _ in 0..count { let name = take_text(frame, &mut at)?; let kind = ValueType::decode(take_u32(frame, &mut at).ok_or(Error::InvalidFile)?).ok_or(Error::InvalidFile)?; let data = take_bytes(frame, &mut at)?.to_vec(); values.push((name, Value { kind, data })); } if at != frame.len() { return Err(Error::InvalidFile); } Response::Values(values) },
        registry_wire::RESPONSE_KEY_INFO => { let mut at = 1; let name = take_text(frame, &mut at)?; let subkeys = take_u32(frame, &mut at).ok_or(Error::InvalidFile)?; let max_subkey = take_u32(frame, &mut at).ok_or(Error::InvalidFile)?; let values = take_u32(frame, &mut at).ok_or(Error::InvalidFile)?; let max_value_name = take_u32(frame, &mut at).ok_or(Error::InvalidFile)?; let max_value_data = take_u32(frame, &mut at).ok_or(Error::InvalidFile)?; let class = take_text(frame, &mut at)?; let max_class = take_u32(frame, &mut at).ok_or(Error::InvalidFile)?; let modified = crate::wire::take_u64(frame, &mut at).ok_or(Error::InvalidFile)?; if at != frame.len() { return Err(Error::InvalidFile); } Response::KeyInfo(KeyInfo { name, subkeys, max_subkey, values, max_value_name, max_value_data, class, max_class, modified }) },
        registry_wire::RESPONSE_BYTES => { let mut at = 1; let bytes = take_bytes(frame, &mut at)?.to_vec(); if at != frame.len() { return Err(Error::InvalidFile); } Response::Bytes(bytes) },
        registry_wire::RESPONSE_TEXT => { let mut at = 1; let text = take_text(frame, &mut at)?; if at != frame.len() { return Err(Error::InvalidFile); } Response::Text(text) },
        registry_wire::RESPONSE_REPARSE => { let mut at = 1; let target = take_text(frame, &mut at)?; let rest = take_text(frame, &mut at)?; if at != frame.len() { return Err(Error::InvalidFile); } Response::Reparse { target, rest } },
        registry_wire::RESPONSE_SUBSCRIPTION if frame.len() == 9 => Response::Subscription(u64::from_le_bytes(frame[1..9].try_into().unwrap())),
        registry_wire::RESPONSE_TOKEN if frame.len() == 9 => Response::Token(u64::from_le_bytes(frame[1..9].try_into().unwrap())),
        _ => return Err(Error::InvalidFile),
    };
    Ok(response)
}

const MAX_REPARSE: usize = registry_wire::MAX_REPARSE;

fn root_code(root: Root) -> u8 { match root { Root::LocalMachine => syscall::registry_path::ROOT_MACHINE, Root::CurrentUser => syscall::registry_path::ROOT_CURRENT_USER, Root::Classes => syscall::registry_path::ROOT_CLASSES, Root::Users => syscall::registry_path::ROOT_USERS } }
fn put_u32(out: &mut Vec<u8>, value: u32) { out.extend_from_slice(&value.to_le_bytes()); }
fn put_u64(out: &mut Vec<u8>, value: u64) { out.extend_from_slice(&value.to_le_bytes()); }
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> { if bytes.len() > u32::MAX as usize { return Err(Error::InvalidFile); } put_u32(out, bytes.len() as u32); out.extend_from_slice(bytes); Ok(()) }
fn put_text(out: &mut Vec<u8>, text: &NameStr) -> Result<(), Error> { put_bytes(out, text.as_bytes()) }
fn take_text(bytes: &[u8], at: &mut usize) -> Result<Name, Error> { NameStr::from_wtf8(take_bytes(bytes, at)?).map(ToOwned::to_owned).ok_or(Error::InvalidFile) }
fn take_u32(bytes: &[u8], at: &mut usize) -> Option<u32> { let end = at.checked_add(4)?; let value = u32::from_le_bytes(bytes.get(*at..end)?.try_into().ok()?); *at = end; Some(value) }
fn take_bytes<'a>(bytes: &'a [u8], at: &mut usize) -> Result<&'a [u8], Error> { let len = take_u32(bytes, at).ok_or(Error::InvalidFile)? as usize; let end = at.checked_add(len).ok_or(Error::InvalidFile)?; let value = bytes.get(*at..end).ok_or(Error::InvalidFile)?; *at = end; Ok(value) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{serve_connection, RegistryStore};
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn client_round_trips_typed_operations_over_unix_socket() {
        let base = std::env::temp_dir(); let suffix = std::process::id();
        let socket = base.join(format!("oxide-registry-client-{suffix}.sock")); let database = base.join(format!("oxide-registry-client-{suffix}.db"));
        let _ = std::fs::remove_file(&socket); let _ = std::fs::remove_file(&database);
        let listener = UnixListener::bind(&socket).unwrap();
        let server_database = database.clone();
        let server = thread::spawn(move || { let (mut stream, _) = listener.accept().unwrap(); let mut store = RegistryStore::open(&server_database, crate::Hive::Account).unwrap(); serve_connection(&mut stream, &mut store).unwrap(); });
        let mut client = Client::connect(&socket).unwrap();
        assert!(matches!(client.execute(Request::Create { root: Root::CurrentUser, subkey: "Software".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap(), Response::Created { .. }));
        let key = match client.execute(Request::Create { root: Root::CurrentUser, subkey: "Software\\Oxide".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }).unwrap() { Response::Created { handle: key, .. } => key, response => panic!("unexpected response: {response:?}") };
        assert_eq!(client.execute(Request::QueryPath { key }).unwrap(), Response::Text("HKCU\\Software\\Oxide".into()));
        assert_eq!(client.execute(Request::Set { key, name: "Build".into(), value: Value { kind: ValueType::Dword, data: vec![7, 0, 0, 0] } }).unwrap(), Response::Success);
        assert_eq!(client.execute(Request::Query { key, name: "build".into() }).unwrap(), Response::Value(Value { kind: ValueType::Dword, data: vec![7, 0, 0, 0] }));
        assert_eq!(client.enum_values(key).unwrap(), Response::Values(vec![("Build".into(), Value { kind: ValueType::Dword, data: vec![7, 0, 0, 0] })]));
        assert_eq!(client.enum_keys(key).unwrap(), Response::Keys(Vec::new()));
        assert_eq!(client.flush(key).unwrap(), Response::Success);
        let child_name: Vec<u16> = "Child".encode_utf16().chain([0]).collect();
        let child = match client.create_relative_utf16(key, &child_name, ntsec::access::KEY_READ).unwrap() { Response::Created { handle: child, .. } => child, response => panic!("unexpected response: {response:?}") };
        assert_eq!(client.open_relative_utf16(key, &child_name, ntsec::access::KEY_READ).unwrap(), Response::Handle { handle: KeyHandle(child.raw() + 1), granted: ntsec::access::KEY_READ });
        drop(client); server.join().unwrap(); let _ = std::fs::remove_file(socket); let _ = std::fs::remove_file(database);
    }

    #[test]
    fn utf16_client_methods_require_one_terminated_windows_string() {
        assert_eq!(utf16_text(&[b'S' as u16, b'W' as u16, 0]).unwrap(), "SW");
        assert_eq!(utf16_text(&[b'S' as u16, 0, b'W' as u16]), Err(Error::InvalidPath));
        assert_eq!(utf16_text(&[0xd800, 0]).unwrap().to_utf16(), [0xd800], "an unpaired surrogate is a name unit like any other");
    }
}
