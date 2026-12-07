//! Host socket errors as the statuses and Winsock errors a Windows socket
//! reports them with. `0` is success in both directions.

use syscall::errno::Errno;
use super::uapi::*;

const fn e(errno: Errno) -> i32 { errno as i32 }

/// NTSTATUS for host `errno`; an unmapped error is `STATUS_UNSUCCESSFUL`. # C: O(1)
pub fn ntstatus(errno: i32) -> u32 {
    match errno {
        0 => STATUS_SUCCESS,
        x if x == e(Errno::Ebadf) => STATUS_INVALID_HANDLE,
        x if x == e(Errno::Ebusy) => STATUS_DEVICE_BUSY,
        x if x == e(Errno::Eperm) || x == e(Errno::Eacces) => STATUS_ACCESS_DENIED,
        x if x == e(Errno::Efault) => STATUS_ACCESS_VIOLATION,
        x if x == e(Errno::Einval) || x == e(Errno::Edestaddrreq) || x == e(Errno::Enoprotoopt) => STATUS_INVALID_PARAMETER,
        x if x == e(Errno::Enfile) || x == e(Errno::Emfile) => STATUS_TOO_MANY_OPENED_FILES,
        x if x == e(Errno::Einprogress) || x == e(Errno::Eagain) => STATUS_DEVICE_NOT_READY,
        x if x == e(Errno::Ealready) || x == e(Errno::Enetdown) => STATUS_NETWORK_BUSY,
        x if x == e(Errno::Enotsock) => STATUS_OBJECT_TYPE_MISMATCH,
        x if x == e(Errno::Emsgsize) => STATUS_BUFFER_OVERFLOW,
        x if x == e(Errno::Eprotonosupport) || x == e(Errno::Esocktnosupport) || x == e(Errno::Epfnsupport)
            || x == e(Errno::Eafnosupport) || x == e(Errno::Eprototype) || x == e(Errno::Eopnotsupp) => STATUS_NOT_SUPPORTED,
        x if x == e(Errno::Eaddrinuse) => STATUS_SHARING_VIOLATION,
        x if x == e(Errno::Enodev) || x == e(Errno::Eaddrnotavail) => STATUS_INVALID_ADDRESS_COMPONENT,
        x if x == e(Errno::Econnrefused) => STATUS_CONNECTION_REFUSED,
        x if x == e(Errno::Eshutdown) => STATUS_PIPE_DISCONNECTED,
        x if x == e(Errno::Enotconn) => STATUS_INVALID_CONNECTION,
        x if x == e(Errno::Etimedout) => STATUS_IO_TIMEOUT,
        x if x == e(Errno::Enetunreach) => STATUS_NETWORK_UNREACHABLE,
        x if x == e(Errno::Ehostunreach) => STATUS_HOST_UNREACHABLE,
        x if x == e(Errno::Epipe) || x == e(Errno::Econnreset) => STATUS_CONNECTION_RESET,
        x if x == e(Errno::Econnaborted) => STATUS_CONNECTION_ABORTED,
        x if x == e(Errno::Eisconn) => STATUS_CONNECTION_ACTIVE,
        _ => STATUS_UNSUCCESSFUL,
    }
}

/// NTSTATUS for host `errno` as the data path and the pass-through options
/// report it: a missing destination is an invalid connection, an
/// unavailable address an invalid parameter. # C: O(1)
pub fn client_ntstatus(errno: i32) -> u32 {
    match errno {
        x if x == e(Errno::Edestaddrreq) => STATUS_INVALID_CONNECTION,
        x if x == e(Errno::Eaddrnotavail) => STATUS_INVALID_PARAMETER,
        x if x == e(Errno::Enodev) => STATUS_UNSUCCESSFUL,
        x => ntstatus(x),
    }
}

/// Winsock error for host `errno`; an unmapped error is `WSAEFAULT`. # C: O(1)
pub fn wsa_error(errno: i32) -> u32 {
    match errno {
        0 => 0,
        x if x == e(Errno::Eintr) => WSAEINTR,
        x if x == e(Errno::Ebadf) => WSAEBADF,
        x if x == e(Errno::Eperm) || x == e(Errno::Eacces) => WSAEACCES,
        x if x == e(Errno::Efault) => WSAEFAULT,
        x if x == e(Errno::Einval) => WSAEINVAL,
        x if x == e(Errno::Emfile) => WSAEMFILE,
        x if x == e(Errno::Einprogress) || x == e(Errno::Eagain) => WSAEWOULDBLOCK,
        x if x == e(Errno::Ealready) => WSAEALREADY,
        x if x == e(Errno::Enotsock) => WSAENOTSOCK,
        x if x == e(Errno::Edestaddrreq) => WSAEDESTADDRREQ,
        x if x == e(Errno::Emsgsize) => WSAEMSGSIZE,
        x if x == e(Errno::Eprototype) => WSAEPROTOTYPE,
        x if x == e(Errno::Enoprotoopt) => WSAENOPROTOOPT,
        x if x == e(Errno::Eprotonosupport) => WSAEPROTONOSUPPORT,
        x if x == e(Errno::Esocktnosupport) => WSAESOCKTNOSUPPORT,
        x if x == e(Errno::Eopnotsupp) => WSAEOPNOTSUPP,
        x if x == e(Errno::Epfnsupport) => WSAEPFNOSUPPORT,
        x if x == e(Errno::Eafnosupport) => WSAEAFNOSUPPORT,
        x if x == e(Errno::Eaddrinuse) => WSAEADDRINUSE,
        x if x == e(Errno::Eaddrnotavail) => WSAEADDRNOTAVAIL,
        x if x == e(Errno::Enetdown) => WSAENETDOWN,
        x if x == e(Errno::Enetunreach) => WSAENETUNREACH,
        x if x == e(Errno::Enetreset) => WSAENETRESET,
        x if x == e(Errno::Econnaborted) => WSAECONNABORTED,
        x if x == e(Errno::Epipe) || x == e(Errno::Econnreset) => WSAECONNRESET,
        x if x == e(Errno::Enobufs) => WSAENOBUFS,
        x if x == e(Errno::Eisconn) => WSAEISCONN,
        x if x == e(Errno::Enotconn) => WSAENOTCONN,
        x if x == e(Errno::Eshutdown) => WSAESHUTDOWN,
        x if x == e(Errno::Etoomanyrefs) => WSAETOOMANYREFS,
        x if x == e(Errno::Etimedout) => WSAETIMEDOUT,
        x if x == e(Errno::Econnrefused) => WSAECONNREFUSED,
        x if x == e(Errno::Eloop) => WSAELOOP,
        x if x == e(Errno::Enametoolong) => WSAENAMETOOLONG,
        x if x == e(Errno::Ehostdown) => WSAEHOSTDOWN,
        x if x == e(Errno::Ehostunreach) => WSAEHOSTUNREACH,
        x if x == e(Errno::Enotempty) => WSAENOTEMPTY,
        x if x == e(Errno::Eusers) => WSAEUSERS,
        x if x == e(Errno::Edquot) => WSAEDQUOT,
        x if x == e(Errno::Estale) => WSAESTALE,
        x if x == e(Errno::Eremote) => WSAEREMOTE,
        _ => WSAEFAULT,
    }
}
