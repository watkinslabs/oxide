//! Synthetic procfs inode identities, grouped by exported namespace.
pub(crate) const NET_DEV: u64 = 0xFEED_0001;
pub(crate) const NET_TCP: u64 = 0xFEED_0002;
pub(crate) const NET_UDP: u64 = 0xFEED_0003;
pub(crate) const MODULES: u64 = 0xFEED_0004;
pub(crate) const NET_ROUTE: u64 = 0xFEED_0005;
pub(crate) const NET_ARP: u64 = 0xFEED_0006;
pub(crate) const NET_UNIX: u64 = 0xFEED_0007;
pub(crate) const NET_IF_INET6: u64 = 0xFEED_0008;
pub(crate) const NET_SNMP: u64 = 0xFEED_0009;
pub(crate) const NET_TCP6: u64 = 0xFEED_000A;
pub(crate) const NET_UDP6: u64 = 0xFEED_000B;
pub(crate) const NET_RAW: u64 = 0xFEED_000C;
pub(crate) const NET_RAW6: u64 = 0xFEED_000D;
pub(crate) const NET_ICMP: u64 = 0xFEED_000E;
pub(crate) const NET_ICMP6: u64 = 0xFEED_000F;
pub(crate) const NET_SOFTNET_STAT: u64 = 0xFEED_0010;
pub(crate) const NET_NETLINK: u64 = 0xFEED_0011;
pub(crate) const NET_NETSTAT: u64 = 0xFEED_0012;
pub(crate) const NET_PACKET: u64 = 0xFEED_0013;
pub(crate) const NET_SNMP6: u64 = 0xFEED_0014;
pub(crate) const NET_NF_CONNTRACK: u64 = 0xFEED_0015;
pub(crate) const NET_BONDING: u64 = 0xFEED_0016;
/// Reserved for the `dyn_file` namespace-generated-body test fixture; no live
/// `/proc` file claims it.
#[cfg(test)]
pub(crate) const NS_GENERATED: u64 = 0xFEED_1000;
pub(crate) const SELF_STATUS: u64 = 0x3000_1000;
pub(crate) const SELF_CMDLINE: u64 = 0x3000_1100;
pub(crate) const SELF_STAT: u64 = 0x3000_1200;
pub(crate) const SELF_MAPS: u64 = 0x3000_1300;
pub(crate) const SELF_FD_DIR: u64 = 0x3000_1500;
pub(crate) const SELF_COMM: u64 = 0x3000_1700;
pub(crate) const SELF_ENVIRON: u64 = 0x3000_1800;
pub(crate) const UPTIME: u64 = 0x3000_1900;
pub(crate) const MEMINFO: u64 = 0x3000_1A00;
/// `/proc/swaps` occupies the inode immediately following `/proc/meminfo`.
const SWAPS_AFTER_MEMINFO: u64 = 1;
pub(crate) const SWAPS: u64 = MEMINFO + SWAPS_AFTER_MEMINFO;
pub(crate) const LOADAVG: u64 = 0x3000_1B00;
pub(crate) const HOSTNAME: u64 = 0x3000_1C00;
pub(crate) const CMDLINE: u64 = 0x3000_1010;
pub(crate) const STAT: u64 = 0x3000_1020;
pub(crate) const CPUINFO: u64 = 0x3000_1021;
pub(crate) const VMSTAT: u64 = 0x3000_1022;
pub(crate) const PARTITIONS: u64 = 0x3000_1023;
pub(crate) const DISKSTATS: u64 = 0x3000_1024;
pub(crate) const INTERRUPTS: u64 = 0x3000_1025;
pub(crate) const SOFTIRQS: u64 = 0x3000_102D;
pub(crate) const DEVICES: u64 = 0x3000_1026;
pub(crate) const FILESYSTEMS: u64 = 0x3000_1028;
pub(crate) const BUDDYINFO: u64 = 0x3000_1027;
/// `/proc/zoneinfo` — the buddy allocator's per-zone rows.
pub(crate) const ZONEINFO: u64 = 0x3000_102E;
pub(crate) const IOMEM: u64 = 0x3000_1029;
/// `/proc/kcore` — the synthetic core file of the running kernel.
pub(crate) const KCORE: u64 = 0x3000_102A;
/// `/proc/sysrq-trigger` — write-only magic-SysRq entry point.
pub(crate) const SYSRQ_TRIGGER: u64 = 0x3000_102B;
pub(crate) const MOUNTS: u64 = 0x3000_0D01;
pub(crate) const MOUNTINFO: u64 = 0x3000_0D02;
pub(crate) const FDINFO_ROOT: u64 = 0x3000_1800;
pub(crate) const FDINFO_FILE: u64 = 0x3000_1820;
pub(crate) const PROC_LINK_STDIN: u64 = 0x3000_1700;
pub(crate) const PROC_LINK_STDOUT: u64 = 0x3000_1701;
pub(crate) const PROC_LINK_STDERR: u64 = 0x3000_1702;
pub(crate) const SMAPS: u64 = 0x3000_1B00;
pub(crate) const SELF_IO: u64 = 0x3000_1D00;
pub(crate) const SELF_LIMITS: u64 = 0x3000_1D01;
/// `/proc/sys/kernel/random/uuid` — regenerated per read.
pub(crate) const RANDOM_UUID: u64 = 0x3000_1D02;
/// `/sys/kernel/random/uuid` — same generator, distinct inode identity.
pub(crate) const SYS_RANDOM_UUID: u64 = 0x3000_1D03;
/// `/proc/keys` — rendered per read in the reading task's context.
pub(crate) const KEYS: u64 = 0x3000_1D04;
/// `/proc/key-users` — the per-uid key charge table.
pub(crate) const KEY_USERS: u64 = 0x3000_1D05;
/// `/proc/sysvipc/{shm,sem,msg}`.
pub(crate) const SYSVIPC_SHM: u64 = 0x3000_1D06;
pub(crate) const SYSVIPC_SEM: u64 = 0x3000_1D07;
pub(crate) const SYSVIPC_MSG: u64 = 0x3000_1D08;
pub(crate) const CPU_ROOT: u64 = HOSTNAME;
pub(crate) const CPU_ATTR_ONLINE: u64 = 0x3000_1C01;
pub(crate) const CPU_ATTR_OFFLINE: u64 = 0x3000_1C02;
pub(crate) const CPU_ATTR_KERNEL_MAX: u64 = 0x3000_1C03;
pub(crate) const CPU_ATTR_UEVENT: u64 = 0x3000_1C04;
pub(crate) const CPU_DIR: u64 = SELF_IO;
pub(crate) const CPU_ONLINE: u64 = 0x3000_1D80;
pub(crate) const CPU_UEVENT: u64 = 0x3000_1DC0;
pub(crate) const CPU_TOPOLOGY_DIR: u64 = 0x3000_1E00;
pub(crate) const CPU_TOPOLOGY_ATTR: u64 = 0x3000_1F00;
pub(crate) const CPU_SCALING_DIR: u64 = 0x3000_2000;
pub(crate) const CPU_SCALING_STATS_DIR: u64 = 0x3000_2100;
pub(crate) const CPU_SCALING_ATTR: u64 = 0x3000_2200;
pub(crate) const CPU_IDLE_DIR: u64 = 0x3000_2300;
pub(crate) const CPU_IDLE_STATE_DIR: u64 = 0x3000_2400;
pub(crate) const CPU_IDLE_ATTR: u64 = 0x3000_2600;
pub(crate) const PRESSURE_CPU: u64 = 0x3000_1A00;
pub(crate) const PRESSURE_MEMORY: u64 = 0x3000_1A01;
pub(crate) const PRESSURE_IO: u64 = 0x3000_1A02;
/// `/proc/driver/rtc`.
pub(crate) const DRIVER_RTC: u64 = 0x3000_1A10;
pub(crate) const PROC_ROOT: u64 = 0x3000_0001;
/// `/proc/self` magic symlink. # C: O(1)
pub(crate) const PROC_DEVICE_TREE_LINK: u64 = 0x3000_0090;
pub(crate) const PROC_SELF_LINK: u64 = 0x3000_0002;
/// `/proc/thread-self` magic symlink. # C: O(1)
pub(crate) const PROC_THREAD_SELF_LINK: u64 = 0x3000_0003;
pub(crate) const LIVE_INO_TAG: u64 = 0x3000_0000_0000_0000;
