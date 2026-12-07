use super::*;

const RETRANS_NS: u64 = 0x5443_505f_5254_58;

#[test]
fn retransmit_mib_counts_only_successful_output() {
    crate::mib::forget(RETRANS_NS);
    super::tcp_timer::account_retransmit(RETRANS_NS, Ok(()));
    super::tcp_timer::account_retransmit(RETRANS_NS, Err(NetError::Enetunreach));
    assert_eq!(crate::mib::get(RETRANS_NS, crate::mib::Mib::TcpRetransSegs), 1);
    crate::mib::forget(RETRANS_NS);
}

fn time_wait_entry(net_ns: u64, port: u16) -> (TcpKey, Arc<TcpEntry>) {
    let local = Endpoint { ip: IpAddr::V4(Ipv4Addr::LOOPBACK), port };
    let remote = Endpoint { ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), port: 80 };
    let namespace = if net_ns == 0 { network_namespace::initial() }
        else { network_namespace::lookup_u64(net_ns).expect("live timer-test namespace") };
    let bind = Arc::new(TcpBindReservation::new(
        namespace, local, None, false, false, 0, false));
    let mut conn = TcpConn::new_client(local, remote, 1);
    conn.state = crate::tcp_state::TcpState::TimeWait;
    conn.tw_start_ns = 123;
    let key = TcpKey {
        local_ip: local.ip, local_port: local.port,
        remote_ip: remote.ip, remote_port: remote.port,
    };
    (key, Arc::new(TcpEntry::new_bound_with_error(
        conn, Arc::new(crate::SocketError::new()), Some(bind),
    )))
}

#[test]
fn transport_entry_pins_namespace_owner_through_timer_work() {
    let stack = NetStack::new();
    let owner = crate::net_ns::test_support::allocate_namespace();
    let net_ns = owner.id().as_u64();
    let (init_key, init_entry) = time_wait_entry(0, 40_001);
    let (dead_key, dead_entry) = time_wait_entry(net_ns, 40_002);
    stack.inet_tables_for(&init_entry.owner.net_namespace).tcp_conns.lock()
        .insert(init_key, crate::stack::TcpSlot::Sock(init_entry.clone()));
    stack.inet_tables_for(&dead_entry.owner.net_namespace).tcp_conns.lock()
        .insert(dead_key, crate::stack::TcpSlot::Sock(dead_entry.clone()));
    stack.activate_tcp_timers(&init_entry);
    stack.activate_tcp_timers(&dead_entry);

    drop(owner);

    assert_eq!(init_entry.conn.lock().tw_start_ns, 123, "init timer retains its socket state");
    assert_eq!(dead_entry.conn.lock().tw_start_ns, 123, "timer retains its socket state");
    assert!(network_namespace::lookup_u64(net_ns).is_some(),
        "transport entry retains concrete namespace owner");
    super::tcp_listener::remove_tcp_entry_exact(&stack.inet_tables(net_ns), &dead_key, &dead_entry);
    drop(dead_entry);
    assert!(network_namespace::lookup_u64(net_ns).is_none(),
        "final transport release drops namespace owner");
    super::tcp_listener::remove_tcp_entry_exact(&stack.inet_tables(0), &init_key, &init_entry);
}


fn table_holds(stack: &NetStack, key: &TcpKey) -> bool {
    stack.inet_tables(0).tcp_conns.lock().contains_key(key)
}

// FIN-WAIT-2 is timed only for an orphan: a socket still open after
// shutdown(SHUT_WR) waits for the peer's FIN however long it takes.
#[test]
fn only_an_orphan_fin_wait_2_is_reaped() {
    let stack = NetStack::new();
    let (key, entry) = time_wait_entry(0, 40_011);
    { let mut c = entry.conn.lock(); c.state = crate::tcp_state::TcpState::FinWait2; c.tw_start_ns = 1; }
    stack.inet_tables(0).tcp_conns.lock().insert(key, crate::stack::TcpSlot::Sock(entry.clone()));
    let hour = 3_600_000_000_000u64;
    stack.tcp_retx_tick(hour);
    assert_eq!(entry.conn.lock().state, crate::tcp_state::TcpState::FinWait2);
    assert!(table_holds(&stack, &key));
    let hold = { let mut c = entry.conn.lock(); c.orphan = true;
        c.fin_time_ns(super::tcp_timer::fin_timeout_ns(0)) };
    stack.tcp_retx_tick(hold);
    assert!(table_holds(&stack, &key), "the orphan hold has not run out");
    stack.tcp_retx_tick(1 + hold);
    assert_eq!(entry.conn.lock().state, crate::tcp_state::TcpState::Closed);
    assert!(!table_holds(&stack, &key));
}

// TIME-WAIT holds for its full length from entry.
#[test]
fn time_wait_holds_its_full_length_from_entry() {
    let stack = NetStack::new();
    let (key, entry) = time_wait_entry(0, 40_012);
    stack.inet_tables(0).tcp_conns.lock().insert(key, crate::stack::TcpSlot::Sock(entry.clone()));
    let tw = crate::tcp_conn::io::TIME_WAIT_NS;
    stack.tcp_retx_tick(123 + tw - 1);
    assert!(table_holds(&stack, &key));
    stack.tcp_retx_tick(123 + tw);
    assert!(!table_holds(&stack, &key));
}

// The orphan hold follows the connection's namespace `tcp_fin_timeout`.
#[test]
fn fin_timeout_is_read_from_the_namespace() {
    let owner = crate::net_ns::test_support::allocate_namespace();
    let ns = owner.id().as_u64();
    assert_eq!(super::tcp_timer::fin_timeout_ns(ns), 60_000_000_000);
    crate::sysctl::set_value_in(ns, crate::net_ns::NetSysctlKey::TcpFinTimeout, 7).unwrap();
    assert_eq!(super::tcp_timer::fin_timeout_ns(ns), 7_000_000_000);
    assert_eq!(crate::sysctl::tcp_fin_timeout_s_in(ns), 7);
}
