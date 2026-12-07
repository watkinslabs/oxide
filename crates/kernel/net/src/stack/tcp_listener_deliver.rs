// B1618: TCP passive-open (listener) delivery, split out of `stack/tcp.rs`.
//
// `deliver_tcp_packet` had both delivery branches in one frame: the established
// path that continues into transmit, and this one, which materialises a whole
// `TcpConn` by value plus the child socket's filter and PMTU state. LLVM reserves
// the union, so every established-connection delivery — reached from a `sendmsg`
// already ~9 KiB deep on a 16 KiB stack — paid for locals it never touched.

use super::*;
use super::tcp_tx::TcpTxPolicy;

impl NetStack {
    /// Passive open: match a listener for a SYN and instantiate the child connection.
    /// # C: O(bucket) select + O(segment) handler
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_tcp_to_listener(&self, net_ns: u64, iface: NetIfaceId,
        src_ip: IpAddr, dst_ip: IpAddr, seg: &[u8], packet: &[u8],
        hdr: &crate::tcp_hdr::TcpHdr, key: TcpKey, tables: &super::inet_tables::InetTables,
        hop: u8, ipv6: bool) -> NetResult<()>
    {
        let syn = (hdr.flags & tcp_flags::SYN) != 0;
        // No socket at all on this port (no listener the segment may reach):
        // everything but a reset is answered with one, which is what fails a
        // connect to a closed port at once instead of after SYN retries.
        let listening = {
            let g = tables.tcp_listens.lock();
            super::tcp_listener::lookup_listen_bucket(&g, dst_ip, hdr.dst_port).is_some_and(|bucket|
                bucket.iter().any(|l| l.bound_iface().is_none_or(|id| id == iface)))
        };
        if !listening {
            let payload_len = seg.len().saturating_sub(hdr.payload_offset());
            return self.send_no_socket_reset(net_ns, src_ip, dst_ip, hdr, payload_len);
        }
        // An acknowledgement that matches a listener and no connection is how
        // a SYN-cookie handshake completes: this side answered the SYN and
        // deliberately kept nothing, so there is no half-open child for the
        // acknowledgement to find. A reset is not a completing handshake, and
        // neither is a segment carrying no acknowledgement at all.
        if !syn && ((hdr.flags & tcp_flags::ACK) == 0 || (hdr.flags & tcp_flags::RST) != 0) {
            return Ok(());
        }
        // `net.ipv4.tcp_syncookies` — the one stored copy, read here and
        // nowhere else on this path. Off means an acknowledgement like that
        // cannot be a cookie, because none was ever minted.
        let mode = crate::syncookies::mode_in(net_ns);
        if !syn && mode == crate::syncookies::OFF { return Ok(()); }
        let Some((listener, keep)) = select_listener_for_syn(
            self, net_ns, iface, src_ip, dst_ip, seg, packet, hdr, tables, hop, ipv6)
        else { return Ok(()); };
        let seg = &seg[..keep];
        // F180b: synthesise a per-conn local endpoint that pins the
        // wildcard listener to the actual delivery dst — so outbound
        // segments carry a real src, not 0.0.0.0/::.
        let mut local_ep = listener.local;
        if local_ep.ip == IpAddr::V4(Ipv4Addr::ANY) || local_ep.ip == IpAddr::V6(Ipv6Addr::ANY) {
            local_ep.ip = dst_ip;
        }
        // F192: enforce listen backlog, three-state. A SYN queue at cap only
        // drops the request where the namespace forbids cookies; otherwise the
        // request is answered statelessly instead, which is what keeps a
        // listener under load answering connections it would otherwise refuse.
        // At `tcp_syncookies=2` the queue is never consulted at all.
        let mut reserved = false;
        let admit = if !syn { crate::syncookies::Admit::Cookie } else {
            if mode != crate::syncookies::ALWAYS { reserved = listener.reserve_backlog(); }
            crate::syncookies::admit(mode, !reserved)
        };
        if admit == crate::syncookies::Admit::Drop { return Ok(()); }
        // A listener whose ACCEPT queue is already full drops the SYN here,
        // before a request exists — completing a handshake the program can
        // never be handed only costs both ends a connection that has to be
        // torn down again. Asked after the SYN queue, so a listener under a
        // flood still answers with a cookie rather than reaching this rung.
        if syn && listener.accept_queue_full() {
            if reserved { listener.syn_backlog_used.fetch_sub(1,
                ::core::sync::atomic::Ordering::AcqRel); }
            return Ok(());
        }
        // The last quarter of `tcp_max_syn_backlog` is reserved for peers a
        // previous connection proved reachable, so forged SYNs from addresses
        // this host has never completed a handshake with cannot crowd them
        // out. Only where cookies are off — with cookies the overflow already
        // has a stateless answer and needs no reserve.
        if syn && admit != crate::syncookies::Admit::Cookie
            && !crate::listen_queue::admit_unproven_request(
                listener.syn_qlen(), crate::sysctl::tcp_max_syn_backlog_in(net_ns),
                mode != crate::syncookies::OFF,
                crate::listen_queue::peer_is_proven(net_ns, dst_ip, src_ip))
        {
            if reserved { listener.syn_backlog_used.fetch_sub(1,
                ::core::sync::atomic::Ordering::AcqRel); }
            return Ok(());
        }
        // F184: SYN-ACK we're about to build advertises our MSS too.
        let bound = listener.bound_iface();
        let ip_mode = listener.ip_mtu_discover.load(
            ::core::sync::atomic::Ordering::Acquire);
        let ipv6_mode = listener.ipv6_mtu_discover.load(
            ::core::sync::atomic::Ordering::Acquire);
        // The request is admitted under the listening socket's mark, and every
        // route question it asks — MSS, path MTU, metrics — is answered by the
        // route that mark selects, the same one the child will transmit over.
        let mark = listener.mark.load(::core::sync::atomic::Ordering::Acquire) as u32;
        let own_mss = self.mss_for_dst_on_iface_pmtu_modes_in(
            net_ns, src_ip, bound, ip_mode, ipv6_mode, mark);
        let path_mtu = self.tcp_path_mtu_in(net_ns, src_ip, bound, ip_mode, ipv6_mode, mark)
            .unwrap_or(0);
        let metrics = self.route_metrics_for_dst_mark_in(net_ns, src_ip, bound, mark);
        if !syn {
            // The acknowledgement half: rebuild the handshake the cookie
            // proves happened, or stay silent.
            let Some(req) = self.check_syn_cookie(net_ns, &listener, src_ip, dst_ip, seg, hdr,
                ipv6, metrics) else { return Ok(()); };
            return self.open_from_syn_cookie(net_ns, iface, src_ip, dst_ip, seg, packet, key,
                tables, ipv6, local_ep, own_mss, path_mtu, metrics, &listener, &req);
        }
        if admit == crate::syncookies::Admit::Cookie {
            // The SYN half: answer and remember nothing. No child, no table
            // entry, no timer — a forged SYN costs this listener no memory.
            return self.send_syn_cookie(net_ns, &listener, local_ep, src_ip, dst_ip, seg, hdr,
                ipv6, own_mss, path_mtu, metrics);
        }
        // Handshake input runs against the heap-resident child, so the
        // connection state never occupies a frame on the delivery path.
        // Decided before the SYN is processed: the handshake builds its
        // SYN-ACK from this, and a SYN whose data is taken must deliver that
        // data before the acknowledgement covering it is built.
        let plan = super::tcp_fastopen::plan(&listener, hdr, seg, src_ip, dst_ip, &metrics);
        if !plan.accept {
            // The ordinary passive open. Nothing about this SYN needs a
            // connection yet, so none is kept: the negotiation runs once and
            // what it produced is retained as a request a fraction of the
            // size.
            return self.open_request(net_ns, iface, src_ip, dst_ip, seg, packet, hdr, key,
                &tables, &listener, local_ep, own_mss, path_mtu, metrics, plan, ipv6);
        }
        let new_entry = build_passive_child(local_ep, own_mss, path_mtu, metrics, packet, &listener,
            bound, iface, ipv6);
        plan.install(&new_entry);
        let resp = match new_entry.conn.lock().input_prevalidated_with_options(src_ip, dst_ip, seg,
            crate::sysctl::tcp_option_permissions_in(net_ns)) {
            Ok(resp) => resp,
            Err(_) => {
                new_entry.release_syn_backlog();
                return Err(NetError::Einval);
            }
        };
        if !super::tcp_listener::publish_passive_child(&tables, &listener, key, &new_entry) {
            return Ok(());
        }
        // A fast-open child is accept-ready at the SYN: the program is handed
        // the request now, complete with its data, and the acknowledgement
        // that finishes the handshake arrives against a child already queued.
        if plan.accept && !publish_fastopen_child(&tables, &listener, &key, &new_entry) {
            return Ok(());
        }
        if let Some(r) = resp {
            if let Err(error) = self.send_tcp_segment_in(net_ns, dst_ip, src_ip, &r, 0, bound,
                TcpTxPolicy::Entry(&new_entry))
            {
                super::tcp_listener::remove_tcp_entry_exact(&tables, &key, &new_entry);
                new_entry.release_backlog();
                new_entry.conn.lock().state = crate::tcp_state::TcpState::Closed;
                return Err(error);
            }
            super::stamp_last_sent(&new_entry, 1);
            crate::mib::bump(net_ns, crate::mib::Mib::TcpPassiveOpens);
        }
        self.activate_tcp_timers(&new_entry);
        Ok(())
    }

    /// Negotiate one SYN and keep the result as a request.
    ///
    /// The negotiation runs on a connection that exists only for the length of
    /// this call — the same shape the stateless cookie answer uses — and what
    /// it decided is recorded. The SYN-ACK is then built from that record, so
    /// the segment this sends and the segments the retransmit timer sends come
    /// from one place.
    /// # C: O(segment)
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn open_request(&self, net_ns: u64, iface: NetIfaceId, src_ip: IpAddr, dst_ip: IpAddr,
        seg: &[u8], packet: &[u8], hdr: &crate::tcp_hdr::TcpHdr, key: TcpKey,
        tables: &super::inet_tables::InetTables, listener: &Arc<TcpListenEntry>,
        local_ep: Endpoint, own_mss: u16, path_mtu: u32,
        metrics: crate::route_metrics::RouteMetrics, plan: super::tcp_fastopen::Plan,
        ipv6: bool) -> NetResult<()>
    {
        let mut conn = alloc::boxed::Box::new(TcpConn::new_listener(local_ep));
        conn.own_mss = own_mss;
        conn.path_mtu = path_mtu;
        conn.apply_route_metrics(metrics);
        plan.install_conn(&mut conn);
        let (iif, ttl, tos) = crate::tcp_conn::passive_rcv_header(packet, ipv6, iface.raw());
        conn.rcv_iif = iif;
        conn.rcv_ttl = ttl;
        conn.rcv_tos = tos;
        if conn.input_prevalidated_with_options(src_ip, dst_ip, seg,
            crate::sysctl::tcp_option_permissions_in(net_ns)).is_err() {
            listener.syn_backlog_used.fetch_sub(1, ::core::sync::atomic::Ordering::AcqRel);
            return Err(NetError::Einval);
        }
        // Record the handshake packet the request was opened by only where the
        // listener asked for it. A listener that never did would otherwise
        // give every half-open a heap copy of a SYN nobody will read, which is
        // precisely the cost a flood is trying to impose.
        let syn_bytes = (listener.save_syn.load(::core::sync::atomic::Ordering::Acquire) != 0)
            .then(|| packet[..::core::cmp::min(packet.len(), crate::stack::SAVED_SYN_MAX)].to_vec());
        let req = Arc::new(TcpReq::from_negotiated(&conn, local_ep, hdr.window, listener, iface,
            ipv6, listener.mark.load(::core::sync::atomic::Ordering::Acquire), metrics,
            syn_bytes));
        drop(conn);
        if !super::tcp_listener::publish_request(tables, listener, key, &req) { return Ok(()); }
        let segment = req.synack();
        if let Err(error) = self.send_tcp_segment_in(net_ns, dst_ip, src_ip, &segment, 0,
            listener.bound_iface(), super::tcp_tx::TcpTxPolicy::Listener(listener))
        {
            req.release_syn_backlog();
            super::tcp_listener::remove_tcp_request_exact(tables, &key, &req);
            return Err(error);
        }
        crate::mib::bump(net_ns, crate::mib::Mib::TcpPassiveOpens);
        self.activate_req_timer(&req);
        Ok(())
    }
}

/// Move a fast-open child from the half-open population to the accept queue at
/// once. A listener whose accept backlog is full, or that closed underneath
/// the SYN, drops the child rather than leaving one nothing will ever accept —
/// the peer retransmits its SYN and gets an ordinary handshake. # C: O(1)
fn publish_fastopen_child(tables: &super::inet_tables::InetTables,
                          listener: &Arc<TcpListenEntry>, key: &TcpKey,
                          entry: &Arc<TcpEntry>) -> bool
{
    if entry.promote_to_accept_backlog() && listener.enqueue_accepted(entry.clone()) {
        return true;
    }
    entry.release_backlog();
    entry.conn.lock().state = crate::tcp_state::TcpState::Closed;
    super::tcp_listener::remove_tcp_entry_exact(tables, key, entry);
    false
}

/// Build the passive child connection directly onto the heap.
///
/// Pick the listener a SYN belongs to and how much of the segment its filter
/// retains.
///
/// `#[inline(never)]` and separate on purpose: the candidate bucket, the
/// reuseport selection and the two filter contexts are dead the moment a
/// listener is chosen, but inlined they keep their slots reserved for the rest
/// of the passive open — which transmits a SYN-ACK and, over loopback,
/// re-enters the whole receive path on top of them.
/// # C: O(bucket) select + O(segment) filter
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn select_listener_for_syn(stack: &NetStack, net_ns: u64, iface: NetIfaceId, src_ip: IpAddr,
    dst_ip: IpAddr, seg: &[u8], packet: &[u8], hdr: &crate::tcp_hdr::TcpHdr,
    tables: &super::inet_tables::InetTables, hop: u8, ipv6: bool)
    -> Option<(Arc<TcpListenEntry>, usize)>
{
    let bucket = {
        let g = tables.tcp_listens.lock();
        super::tcp_listener::lookup_listen_bucket(&g, dst_ip, hdr.dst_port)
    }?;
    // F192: an attached SO_REUSEPORT program picks the listener; without
    // one the 4-tuple hash distributes. Single-entry bucket -> idx 0.
    let idx = super::tcp_listener::select_listener_index(
        &bucket, src_ip, hdr.src_port, hdr.dst_port, seg, hdr.payload_offset())?;
    let mut listener = None;
    for off in 0..bucket.len() {
        let cand = bucket[(idx + off) % bucket.len()].clone();
        // A listener demanding a hop-limit minimum drops the connection
        // request silently, exactly as an established socket does.
        if cand.min_hop.refuses(hop, ipv6) { continue; }
        if cand.bound_iface().is_none_or(|id| id == iface) {
            listener = Some(cand);
            break;
        }
    }
    let listener = listener?;
    let protocol = match dst_ip {
        IpAddr::V4(_) => crate::addr::eth_p::IPV4,
        IpAddr::V6(_) => crate::addr::eth_p::IPV6,
    };
    if !crate::cgroup_bpf::ingress(&listener.owner, packet, protocol, iface) { return None; }
    let keep = crate::bpf_filter::retained_tcp_len(
        listener.bpf_filter.verdict_with_context(crate::bpf_filter::FilterContext {
            packet: seg, protocol, ifindex: Some(iface.raw()),
            pay_offset: hdr.payload_offset() as u32,
            hatype: stack.ifaces.lookup_in_ns(iface, net_ns)
                .map_or(0, |dev| dev.hardware_type()),
        }), seg,
    )?;
    Some((listener, keep))
}

/// `#[inline(never)]` and separate on purpose: a `TcpConn` plus the `TcpEntry` that
/// wraps it are hundreds of bytes each, and constructing them inline put both in the
/// delivery frame — a frame that then continues into transmit. Linux allocates the
/// child sock (`inet_csk_clone_lock`) rather than building a connection on the stack.
/// # C: O(1)
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_passive_child(local_ep: Endpoint, own_mss: u16, path_mtu: u32,
    metrics: crate::route_metrics::RouteMetrics, packet: &[u8],
    listener: &Arc<TcpListenEntry>, bound: Option<NetIfaceId>, iface: NetIfaceId,
    ipv6: bool) -> Arc<TcpEntry>
{
    // This runs on the SOFTIRQ stack — the 16 KiB per-CPU hardirq stack whose
    // measured peak is already ~14.5 KiB (`sched::kstack`). A `TcpConn` is 584
    // bytes and a `TcpEntry` 688, so holding a fully-built `conn` local ACROSS
    // the entry construction put both in one frame (measured 1816 bytes, the
    // deepest on the receive path). The connection state is behind the entry's
    // own lock, so the child is built first and its fields written through that
    // lock — the same order the reference uses, where the child socket is
    // allocated and then initialised rather than assembled on the stack.
    let child = Arc::new(TcpEntry::new_bound_ip_opts_pacing_ipv6_mark(
        TcpConn::new_listener(local_ep), Arc::new(crate::SocketError::new()), Some(listener.bind.clone()),
        Arc::new(crate::bpf_filter::SocketFilter::inherited(&listener.bpf_filter)),
        Arc::new(::core::sync::atomic::AtomicI32::new(
            listener.ip_mtu_discover.load(::core::sync::atomic::Ordering::Acquire))),
        Arc::new(::core::sync::atomic::AtomicI32::new(
            listener.ipv6_mtu_discover.load(::core::sync::atomic::Ordering::Acquire))),
        Arc::new(::core::sync::atomic::AtomicI32::new(
            listener.ipv6_frag_size.load(::core::sync::atomic::Ordering::Acquire))),
        Some(Arc::downgrade(listener)),
        // The hop-limit minimums stay SHARED with the listener rather than
        // snapshotted: a later write reaches every child, which is what a
        // socket option inherited from a listening socket does.
        listener.min_hop.clone(), Arc::new(crate::sock_opts::sol_ip::IpOpts::default()),
        listener.ipv6_opts.clone(), listener.max_pacing_rate.clone(),
        // The mark, unlike the hop-limit minimums, is SNAPSHOTTED: the request
        // takes the listening socket's mark, and the connection it becomes
        // owns that value from then on rather than tracking the listener.
        Arc::new(::core::sync::atomic::AtomicI32::new(
            listener.mark.load(::core::sync::atomic::Ordering::Acquire))),
    ));
    child.bind.as_ref().unwrap().bound_ifindex.store(bound.map(NetIfaceId::raw).unwrap_or(0),
        ::core::sync::atomic::Ordering::Release);
    {
        let mut conn = child.conn.lock();
        conn.own_mss = own_mss;
        conn.path_mtu = path_mtu;
        conn.apply_route_metrics(metrics);
        // Record the handshake packet the child was opened by, from the
        // network header onward, so an accepted socket that asked for it with
        // `TCP_SAVE_SYN` has something to collect — and ONLY then. A listener
        // that never asked would otherwise give every half-open a heap copy
        // of a SYN nobody will ever read, which is precisely the cost a flood
        // is trying to impose.
        if listener.save_syn.load(::core::sync::atomic::Ordering::Acquire) != 0 {
            conn.syn_bytes = Some(
                packet[..::core::cmp::min(packet.len(), crate::stack::SAVED_SYN_MAX)].to_vec());
        }
        let (iif, ttl, tos) = crate::tcp_conn::passive_rcv_header(packet, ipv6, iface.raw());
        conn.rcv_iif = iif;
        conn.rcv_ttl = ttl;
        conn.rcv_tos = tos;
    }
    child
}
