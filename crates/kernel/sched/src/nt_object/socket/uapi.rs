//! Windows socket (AFD) object values: poll bits, event flags, families,
//! socket types and the statuses the socket server answers with.

/// `AFD_POLL_*` bit indices; `IOCTL_AFD_GET_EVENTS` reports 13 slots.
pub const AFD_POLL_BIT_READ: usize = 0;
pub const AFD_POLL_BIT_OOB: usize = 1;
pub const AFD_POLL_BIT_WRITE: usize = 2;
pub const AFD_POLL_BIT_HUP: usize = 3;
pub const AFD_POLL_BIT_RESET: usize = 4;
pub const AFD_POLL_BIT_CLOSE: usize = 5;
pub const AFD_POLL_BIT_CONNECT: usize = 6;
pub const AFD_POLL_BIT_ACCEPT: usize = 7;
pub const AFD_POLL_BIT_CONNECT_ERR: usize = 8;
pub const AFD_POLL_BIT_COUNT: usize = 13;

pub const AFD_POLL_READ: u32 = 1 << AFD_POLL_BIT_READ;
pub const AFD_POLL_OOB: u32 = 1 << AFD_POLL_BIT_OOB;
pub const AFD_POLL_WRITE: u32 = 1 << AFD_POLL_BIT_WRITE;
pub const AFD_POLL_HUP: u32 = 1 << AFD_POLL_BIT_HUP;
pub const AFD_POLL_RESET: u32 = 1 << AFD_POLL_BIT_RESET;
pub const AFD_POLL_CLOSE: u32 = 1 << AFD_POLL_BIT_CLOSE;
pub const AFD_POLL_CONNECT: u32 = 1 << AFD_POLL_BIT_CONNECT;
pub const AFD_POLL_ACCEPT: u32 = 1 << AFD_POLL_BIT_ACCEPT;
pub const AFD_POLL_CONNECT_ERR: u32 = 1 << AFD_POLL_BIT_CONNECT_ERR;

/// Order in which simultaneous events are posted: CONNECT before READ.
pub const EVENT_BITORDER: [usize; 9] = [AFD_POLL_BIT_CONNECT, AFD_POLL_BIT_CONNECT_ERR, AFD_POLL_BIT_ACCEPT,
    AFD_POLL_BIT_OOB, AFD_POLL_BIT_READ, AFD_POLL_BIT_WRITE, AFD_POLL_BIT_RESET, AFD_POLL_BIT_HUP, AFD_POLL_BIT_CLOSE];

/// `WSAAsyncSelect` network-event flags.
pub const FD_READ: u32 = 0x01;
pub const FD_WRITE: u32 = 0x02;
pub const FD_OOB: u32 = 0x04;
pub const FD_ACCEPT: u32 = 0x08;
pub const FD_CONNECT: u32 = 0x10;
pub const FD_CLOSE: u32 = 0x20;

/// Windows address families.
pub const WS_AF_UNSPEC: u16 = 0;
pub const WS_AF_INET: u16 = 2;
pub const WS_AF_INET6: u16 = 23;
/// Windows socket types.
pub const WS_SOCK_STREAM: u16 = 1;
pub const WS_SOCK_DGRAM: u16 = 2;
pub const WS_SOCK_RAW: u16 = 3;
/// Windows protocol numbers.
pub const WS_IPPROTO_IP: i32 = 0;
pub const WS_IPPROTO_ICMP: i32 = 1;
pub const WS_IPPROTO_IGMP: i32 = 2;
pub const WS_IPPROTO_IPV4: i32 = 4;
pub const WS_IPPROTO_TCP: i32 = 6;
pub const WS_IPPROTO_UDP: i32 = 17;
pub const WS_IPPROTO_IPV6: i32 = 41;
pub const WS_IPPROTO_ICMPV6: i32 = 58;
pub const WS_IPPROTO_RAW: i32 = 255;

/// `shutdown` directions.
pub const SD_RECEIVE: u32 = 0;
pub const SD_SEND: u32 = 1;
pub const SD_BOTH: u32 = 2;

/// Smallest receive buffer a socket is created with.
pub const MIN_RCVBUF: u32 = 65536;

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_ALERTED: u32 = 0x0000_0101;
pub const STATUS_TIMEOUT: u32 = 0x0000_0102;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const STATUS_DEVICE_BUSY: u32 = 0x8000_0011;
pub const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;
pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
pub const STATUS_NO_MEMORY: u32 = 0xc000_0017;
pub const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
pub const STATUS_SHARING_VIOLATION: u32 = 0xc000_0043;
pub const STATUS_DEVICE_NOT_READY: u32 = 0xc000_00a3;
pub const STATUS_PIPE_DISCONNECTED: u32 = 0xc000_00b0;
pub const STATUS_IO_TIMEOUT: u32 = 0xc000_00b5;
pub const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
pub const STATUS_NETWORK_BUSY: u32 = 0xc000_00bf;
pub const STATUS_TOO_MANY_OPENED_FILES: u32 = 0xc000_011f;
pub const STATUS_CANCELLED: u32 = 0xc000_0120;
pub const STATUS_INVALID_CONNECTION: u32 = 0xc000_0140;
pub const STATUS_INVALID_ADDRESS: u32 = 0xc000_0141;
pub const STATUS_INVALID_ADDRESS_COMPONENT: u32 = 0xc000_0207;
pub const STATUS_CONNECTION_RESET: u32 = 0xc000_020d;
pub const STATUS_CONNECTION_REFUSED: u32 = 0xc000_0236;
pub const STATUS_ADDRESS_ALREADY_ASSOCIATED: u32 = 0xc000_0238;
pub const STATUS_CONNECTION_ACTIVE: u32 = 0xc000_023b;
pub const STATUS_NETWORK_UNREACHABLE: u32 = 0xc000_023c;
pub const STATUS_HOST_UNREACHABLE: u32 = 0xc000_023d;
pub const STATUS_CONNECTION_ABORTED: u32 = 0xc000_0241;

/// Winsock error numbers (`WSABASEERR` + n).
pub const WSAEINTR: u32 = 10004;
pub const WSAEBADF: u32 = 10009;
pub const WSAEACCES: u32 = 10013;
pub const WSAEFAULT: u32 = 10014;
pub const WSAEINVAL: u32 = 10022;
pub const WSAEMFILE: u32 = 10024;
pub const WSAEWOULDBLOCK: u32 = 10035;
pub const WSAEALREADY: u32 = 10037;
pub const WSAENOTSOCK: u32 = 10038;
pub const WSAEDESTADDRREQ: u32 = 10039;
pub const WSAEMSGSIZE: u32 = 10040;
pub const WSAEPROTOTYPE: u32 = 10041;
pub const WSAENOPROTOOPT: u32 = 10042;
pub const WSAEPROTONOSUPPORT: u32 = 10043;
pub const WSAESOCKTNOSUPPORT: u32 = 10044;
pub const WSAEOPNOTSUPP: u32 = 10045;
pub const WSAEPFNOSUPPORT: u32 = 10046;
pub const WSAEAFNOSUPPORT: u32 = 10047;
pub const WSAEADDRINUSE: u32 = 10048;
pub const WSAEADDRNOTAVAIL: u32 = 10049;
pub const WSAENETDOWN: u32 = 10050;
pub const WSAENETUNREACH: u32 = 10051;
pub const WSAENETRESET: u32 = 10052;
pub const WSAECONNABORTED: u32 = 10053;
pub const WSAECONNRESET: u32 = 10054;
pub const WSAENOBUFS: u32 = 10055;
pub const WSAEISCONN: u32 = 10056;
pub const WSAENOTCONN: u32 = 10057;
pub const WSAESHUTDOWN: u32 = 10058;
pub const WSAETOOMANYREFS: u32 = 10059;
pub const WSAETIMEDOUT: u32 = 10060;
pub const WSAECONNREFUSED: u32 = 10061;
pub const WSAELOOP: u32 = 10062;
pub const WSAENAMETOOLONG: u32 = 10063;
pub const WSAEHOSTDOWN: u32 = 10064;
pub const WSAEHOSTUNREACH: u32 = 10065;
pub const WSAENOTEMPTY: u32 = 10066;
pub const WSAEUSERS: u32 = 10068;
pub const WSAEDQUOT: u32 = 10069;
pub const WSAESTALE: u32 = 10070;
pub const WSAEREMOTE: u32 = 10071;

/// Largest Windows socket address the server stores (`SOCKADDR_IN6`).
pub const WIN_SOCKADDR_MAX: usize = 28;
