//! Handle-level console objects. Each one's last reference drives its part
//! of the session teardown: a server's ends the session's host link, a
//! console's cancels the queue and releases the active buffer, a screen
//! buffer's tells the host the buffer is gone.

use alloc::sync::Arc;
use super::ConDrvSession;

/// The host end of a session, held by the console host process.
pub struct ConDrvServer { session: Arc<ConDrvSession> }

impl ConDrvServer {
    /// A fresh session's server end. # C: O(1)
    pub fn new() -> Arc<Self> { Arc::new(Self { session: ConDrvSession::new() }) }
    /// Session this server hosts. # C: O(1)
    pub fn session(&self) -> &Arc<ConDrvSession> { &self.session }
}

impl Drop for ConDrvServer {
    fn drop(&mut self) { self.session.server_destroyed(); }
}

/// One console of a session; client processes attach to it.
pub struct ConDrvConsole { session: Arc<ConDrvSession>, generation: u64 }

impl ConDrvConsole {
    pub(super) fn new(session: Arc<ConDrvSession>, generation: u64) -> Arc<Self> { Arc::new(Self { session, generation }) }
    /// Session hosting this console. # C: O(1)
    pub fn session(&self) -> &Arc<ConDrvSession> { &self.session }
    /// Which console of its session this is. # C: O(1)
    pub fn generation(&self) -> u64 { self.generation }
}

impl Drop for ConDrvConsole {
    fn drop(&mut self) { self.session.console_destroyed(self.generation); }
}

/// One screen buffer of a console, named to the host by `id`.
pub struct ConDrvScreenBuffer { session: Arc<ConDrvSession>, generation: u64, id: u32 }

impl ConDrvScreenBuffer {
    pub(super) fn new(session: Arc<ConDrvSession>, generation: u64, id: u32) -> Arc<Self> { Arc::new(Self { session, generation, id }) }
    /// Session hosting this buffer. # C: O(1)
    pub fn session(&self) -> &Arc<ConDrvSession> { &self.session }
    /// Console of the session this buffer belongs to. # C: O(1)
    pub fn generation(&self) -> u64 { self.generation }
    /// Host-visible buffer id. # C: O(1)
    pub fn id(&self) -> u32 { self.id }
}

impl Drop for ConDrvScreenBuffer {
    fn drop(&mut self) { self.session.screen_buffer_destroyed(self.generation, self.id); }
}

/// What a console-device handle refers to.
#[derive(Clone)]
pub enum ConDrvObject {
    Server(Arc<ConDrvServer>),
    Console(Arc<ConDrvConsole>),
    ScreenBuffer(Arc<ConDrvScreenBuffer>),
    /// Console input of whichever console the using process is attached to.
    Input,
    /// Active screen buffer of whichever console the using process is attached to.
    Output,
    /// A process's attachment; closing it detaches the process.
    Connection,
}
