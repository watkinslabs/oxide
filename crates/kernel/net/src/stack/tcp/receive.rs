use super::*;

use super::tcp_tx::TcpTxPolicy;

impl NetStack {

    /// TCP demux. Look up an established connection by 4-tuple
    /// first; on miss, look for a matching listener and (on SYN)
    /// instantiate a new connection from it. Drives the matched
    /// TcpConn's `input`; xmit any returned response segment.
    /// # C: O(log N) lookup + O(payload) handler
    #[cfg(test)]
    pub(crate) fn deliver_tcp_packet(&self, net_ns: u64, iface: NetIfaceId,
                    src_ip: IpAddr, dst_ip: IpAddr, seg: &[u8], packet: &[u8])
        -> NetResult<()>
    {
        // A hop limit of the maximum admits every socket, which is what an
        // adapter with no header in hand must supply.
        self.deliver_tcp_packet_hop(net_ns, iface, src_ip, dst_ip, seg, packet, u8::MAX, None)
    }

    /// Demultiplex one TCP segment, carrying the hop limit its IP header
    /// arrived with so a socket demanding a minimum can refuse it.
    /// # C: O(log N + payload)
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_tcp_packet_hop(&self, net_ns: u64, iface: NetIfaceId,
                    src_ip: IpAddr, dst_ip: IpAddr, seg: &[u8], packet: &[u8], hop: u8,
                    tproxy: Option<crate::pkt::TproxyTarget>)
        -> NetResult<()>
    {
        let wire_dst_ip = dst_ip;
        if seg.len() < TCP_HDR_MIN_LEN { return Err(NetError::Einval); }
        let mut hdr = match crate::tcp_hdr::parse_ip(seg, src_ip, wire_dst_ip) {
            Ok(h) => h, Err(_) => return Ok(()),
        };
        let dst_ip = tproxy.and_then(|target| match wire_dst_ip {
            IpAddr::V4(wire) if target.addr.0[4..] == [0; 12] => Some(IpAddr::V4(
                if target.addr.0[..4] == [0; 4] { wire } else {
                    Ipv4Addr::new(target.addr.0[0], target.addr.0[1],
                        target.addr.0[2], target.addr.0[3])
                })),
            IpAddr::V6(wire) => Some(IpAddr::V6(
                if target.addr.0 == [0; 16] { wire } else { Ipv6Addr(target.addr.0) })),
            _ => None,
        }).unwrap_or(wire_dst_ip);
        if let Some(target) = tproxy {
            if target.port != 0 { hdr.dst_port = target.port; }
        }
        let ipv6 = matches!(dst_ip, IpAddr::V6(_));
        let key = TcpKey {
            local_ip: dst_ip, local_port: hdr.dst_port,
            remote_ip: src_ip, remote_port: hdr.src_port,
        };
        let tables = self.inet_tables(net_ns);
        // Established-conn lookup first.
        let slot = {
            let g = tables.tcp_conns.lock();
            g.get(&key).cloned()
        };
        // A half-open request answers for its own 4-tuple. It owns no
        // connection, so its segments go to the request-only check rather than
        // to a state machine.
        if let Some(super::TcpSlot::Req(req)) = &slot {
            if req.bound_iface().is_some_and(|id| id != iface) { return Ok(()); }
            let Some(listener) = req.listener() else { return Ok(()); };
            if listener.min_hop.refuses(hop, ipv6) { return Ok(()); }
            let protocol = match dst_ip {
                IpAddr::V4(_) => crate::addr::eth_p::IPV4,
                IpAddr::V6(_) => crate::addr::eth_p::IPV6,
            };
            if !crate::cgroup_bpf::ingress(&listener.owner, packet, protocol, iface) {
                return Ok(());
            }
            let Some(keep) = crate::bpf_filter::retained_tcp_len(
                listener.bpf_filter.verdict_with_context(crate::bpf_filter::FilterContext {
                    packet: seg, protocol, ifindex: Some(iface.raw()),
                    pay_offset: hdr.payload_offset() as u32,
                    hatype: self.ifaces.lookup_in_ns(iface, net_ns)
                        .map_or(0, |dev| dev.hardware_type()),
                }), seg,
            ) else { return Ok(()); };
            return self.deliver_tcp_to_request_at(net_ns, src_ip, dst_ip, &seg[..keep], &hdr, key,
                &tables, req, crate::tcp_conn::ka_now_ns());
        }
        if let Some(entry) = slot.and_then(|slot| slot.sock().cloned()) {
            if entry.bound_iface().is_some_and(|id| id != iface) { return Ok(()); }
            // The generalized hop-limit check runs before the segment reaches
            // the state machine, and drops silently.
            if entry.min_hop.refuses(hop, ipv6) { return Ok(()); }
            let observed_state = entry.conn.lock().state;
            let passive_listener = if observed_state == crate::tcp_state::TcpState::SynRecv {
                entry.passive_listener.as_ref().and_then(alloc::sync::Weak::upgrade)
            } else { None };
            let filter = passive_listener.as_ref().map(|listener| &listener.bpf_filter)
                .unwrap_or(&entry.bpf_filter);
            let protocol = match dst_ip {
                IpAddr::V4(_) => crate::addr::eth_p::IPV4,
                IpAddr::V6(_) => crate::addr::eth_p::IPV6,
            };
            if !crate::cgroup_bpf::ingress(&entry.owner, packet, protocol, iface) {
                return Ok(());
            }
            let Some(keep) = crate::bpf_filter::retained_tcp_len(
                filter.verdict_with_context(crate::bpf_filter::FilterContext {
                    packet: seg, protocol, ifindex: Some(iface.raw()),
                    pay_offset: hdr.payload_offset() as u32,
                    hatype: self.ifaces.lookup_in_ns(iface, net_ns)
                        .map_or(0, |dev| dev.hardware_type()),
                }), seg,
            ) else { return Ok(()); };
            let seg = &seg[..keep];
            // F158: wake on either recv_buf growth or terminal state
            let (_pre_len, pre_state, input, _post_len, post_state, fastopen_child, urgent, acked) = {
                let mut c = entry.conn.lock();
                let pre_len = c.recv_buf.len;
                let pre_state = c.state;
                let pre_una = c.snd_una;
                let pre_urg = c.peek_urgent();
                let fastopen_child = c.fastopen_child;
                if pre_state == crate::tcp_state::TcpState::SynRecv {
                    if let Some(listener) = passive_listener.as_ref() {
                        entry.bpf_filter.inherit_from(&listener.bpf_filter);
                    }
                }
                let input = c.input_prevalidated_with_options(src_ip, dst_ip, seg,
                    crate::sysctl::tcp_option_permissions_in(net_ns));
                let payload_len = seg.len().saturating_sub(hdr.payload_offset()) as u32;
                let mut end_seq = hdr.seq.wrapping_add(payload_len);
                if hdr.flags & crate::tcp_hdr::flags::SYN != 0 { end_seq = end_seq.wrapping_add(1); }
                if hdr.flags & crate::tcp_hdr::flags::FIN != 0 { end_seq = end_seq.wrapping_add(1); }
                if ipv6 && c.rcv_nxt == end_seq
                    && !matches!(c.state, crate::tcp_state::TcpState::Listen
                        | crate::tcp_state::TcpState::Closed)
                {
                    if let Ok(ip) = crate::ipv6::Ipv6Hdr::parse(packet) {
                        if let Some(ext) = packet.get(crate::ipv6::IPV6_HDR_LEN..)
                            .map(|bytes| crate::ipv6_ext::collect(ip.next_header, bytes))
                        {
                            if let Some(snapshot) = crate::sock_opts::sol_ipv6::pktoptions::received(
                                entry.ipv6_opts.flags(), ip.dst.0, iface.raw(), ip.hop_limit,
                                ip.traffic_class, ip.flow_label, ext)
                            { c.telemetry.ipv6_pktoptions = Some(alloc::boxed::Box::new(snapshot)); }
                        }
                    }
                }
                let urgent = crate::sock::oob_notify::urgent_arrived(pre_urg, c.peek_urgent());
                let acked = c.snd_una != pre_una;
                (pre_len, pre_state, input, c.recv_buf.len, c.state, fastopen_child, urgent, acked)
            };
            // The peer acknowledged something, so whatever a passing ICMP
            // report said about this path no longer describes it.
            if acked { entry.clear_soft_error(); }
            // Tell the world about a new urgent pointer (Linux
            // `sk_send_sigurg` from the urgent-pointer check): an
            // unconditional `SIGURG` to the receiving description's `f_owner`.
            // The `F_SETSIG` half rides the readiness wake below, whose mask
            // now carries `POLL_PRI`, and is not raised here.
            if urgent { crate::sock::oob_notify::sk_send_sigurg(entry.owner_file()); }
            super::tcp_fastopen::drain_client(self, &entry, crate::tcp_conn::ka_now_ns());
            let resp = match input {
                Ok(resp) => resp,
                Err(crate::tcp_conn::TcpConnError::Reset) => {
                    if matches!(pre_state, crate::tcp_state::TcpState::SynSent
                        | crate::tcp_state::TcpState::SynRecv)
                    {
                        crate::mib::bump(net_ns, crate::mib::Mib::TcpAttemptFails);
                    } else if matches!(pre_state, crate::tcp_state::TcpState::Established
                        | crate::tcp_state::TcpState::CloseWait)
                    {
                        crate::mib::bump(net_ns, crate::mib::Mib::TcpEstabResets);
                    }
                    if let Some(eno) = crate::tcp_conn::io::reset_errno(pre_state) {
                        entry.set_error(eno as i32);
                    }
                    // A fast-open connection the peer reset is what a forged
                    // source address produces, so its charge against the
                    // listener's bound outlives it.
                    entry.release_fastopen_qlen(true);
                    None
                }
                // Data the closed or receive-shut side refused: the connection
                // is gone and the segment is answered with a reset.
                Err(crate::tcp_conn::TcpConnError::AbortOnData) => {
                    if let Some(eno) = crate::tcp_conn::io::reset_errno(pre_state) {
                        entry.set_error(eno as i32);
                    }
                    let payload_len = seg.len().saturating_sub(hdr.payload_offset());
                    let end = crate::tcp_conn::synrecv::end_seq(hdr.seq, payload_len, hdr.flags);
                    Some(entry.conn.lock().build_rst_reply(hdr.flags, hdr.ack, end))
                }
                // A newer SYN for a TIME-WAIT 4-tuple: with a listener on the
                // port the hold is released and the SYN goes to it; without
                // one the hold stays and acknowledges the SYN.
                Err(crate::tcp_conn::TcpConnError::TimeWaitSyn) => {
                    let listening = {
                        let g = tables.tcp_listens.lock();
                        super::tcp_listener::lookup_listen_bucket(&g, dst_ip, hdr.dst_port).is_some()
                    };
                    if !listening {
                        let ack = entry.conn.lock().time_wait_syn_unclaimed(crate::tcp_conn::ka_now_ns());
                        let _ = self.send_tcp_segment_in(net_ns, dst_ip, src_ip, &ack, 0,
                            entry.bound_iface(), TcpTxPolicy::Entry(&entry));
                        self.refresh_tcp_timers(&entry);
                        return Ok(());
                    }
                    entry.conn.lock().state = crate::tcp_state::TcpState::Closed;
                    entry.release_backlog();
                    super::tcp_listener::remove_tcp_entry_exact(&tables, &key, &entry);
                    entry.poll_subs.sleep().wake_all();
                    return self.deliver_tcp_to_listener(net_ns, iface, src_ip, dst_ip, seg,
                        packet, &hdr, key, &tables, hop, ipv6);
                }
                Err(_) => return Err(NetError::Einval),
            };
            // The handshake is over, so what this host remembers about the
            // destination seeds the connection before it sends any data.
            if pre_state != crate::tcp_state::TcpState::Established
                && post_state == crate::tcp_state::TcpState::Established
            {
                super::tcp_metrics::seed_from_cache(&entry);
            }
            if pre_state == crate::tcp_state::TcpState::SynRecv
                && post_state == crate::tcp_state::TcpState::Established
                && fastopen_child
            {
                // The handshake is finished, so the charge this child held
                // against its listener's fast-open bound is given back. It is
                // already in the accept queue and must not be published twice.
                entry.release_fastopen_qlen(false);
            } else if pre_state == crate::tcp_state::TcpState::SynRecv
                && post_state == crate::tcp_state::TcpState::Established
            {
                let Some(listener) = passive_listener else { return Ok(()); };
                if !entry.promote_to_accept_backlog() {
                    // The peer believes this connection is established. A
                    // listener that merely has not drained its accept queue
                    // yet is a transient condition, not a reason to destroy
                    // it: the request stays half-open, its SYN-ACK
                    // retransmits, and the acknowledgement that arrives after
                    // the program calls accept completes the handshake
                    // normally. Only a listener that is GOING AWAY, or a
                    // namespace that asked for the reset, tears it down.
                    let overflow = crate::listen_queue::accept_overflow(
                        crate::sysctl::tcp_abort_on_overflow_in(net_ns));
                    if !listener.is_closed()
                        && overflow == crate::listen_queue::AcceptOverflow::RetainRequest
                    {
                        // Back to the request stage, still holding its SYN
                        // slot, still in the table. Nothing is sent — silence
                        // is what makes the peer's own retransmit drive the
                        // retry.
                        entry.conn.lock().state = crate::tcp_state::TcpState::SynRecv;
                        return Ok(());
                    }
                    // Reset: tell the peer at once rather than leaving it to
                    // discover the connection does not exist here.
                    let rst = {
                        let mut c = entry.conn.lock();
                        c.state = crate::tcp_state::TcpState::SynRecv;
                        c.drop_close()
                    };
                    entry.release_syn_backlog();
                    super::tcp_listener::remove_tcp_entry_exact(&tables, &key, &entry);
                    for seg in &rst {
                        let _ = self.send_tcp_segment_in(net_ns, dst_ip, src_ip, seg, 0,
                            entry.bound_iface(), TcpTxPolicy::Entry(&entry));
                    }
                    return Ok(());
                }
                if !listener.enqueue_accepted(entry.clone()) {
                    entry.release_backlog();
                    entry.conn.lock().state = crate::tcp_state::TcpState::Closed;
                    super::tcp_listener::remove_tcp_entry_exact(&tables, &key, &entry);
                    return Ok(());
                }
            }
            if let Some(r) = resp {
                if let Err(error) = self.send_tcp_segment_in(net_ns, dst_ip, src_ip, &r, 0,
                    entry.bound_iface(), TcpTxPolicy::Entry(&entry))
                {
                    self.refresh_tcp_timers(&entry);
                    return Err(error);
                }
            }
            // F175: post-input output drain. ACK that clears retx_q
            // unblocks Nagle-held sends; pump them out now. Use
            // nodelay=true because the Nagle condition is already
            // expressed by retx_q.is_empty(); calling with true just
            // skips the redundant guard.
            let drain_segs = {
                let mut c = entry.conn.lock();
                let (src, dst, tos) = (c.local.ip, c.remote.ip, ecn_tos(&c));
                let max_pacing_rate = entry.max_pacing_rate.load(::core::sync::atomic::Ordering::Acquire);
                let now_ns = crate::tcp_conn::ka_now_ns();
                let segs = if c.pacing_ready_at(now_ns, max_pacing_rate) {
                    c.output_limit(1500, true, false,
                        if max_pacing_rate == u64::MAX { usize::MAX } else { 1 })
                } else { Vec::new() };
                (segs, src, dst, tos, max_pacing_rate, now_ns)
            };
            let (segs, src, dst, tos, max_pacing_rate, now_ns) = drain_segs;
            for s in &segs {
                if let Err(error) = self.send_tcp_segment_in(net_ns, src, dst, s, tos,
                    entry.bound_iface(), TcpTxPolicy::Entry(&entry))
                {
                    self.refresh_tcp_timers(&entry);
                    return Err(error);
                }
            }
            stamp_last_sent(&entry, segs.len());
            if !segs.is_empty() {
                let bytes = entry.conn.lock().retx_q.back().map_or(0, |seg| seg.payload.len());
                entry.conn.lock().note_paced_output_at(now_ns, bytes, max_pacing_rate);
            }
            self.refresh_tcp_timers(&entry);
            // F159+F181a: wake conn rx + targeted epoll.
            #[cfg(target_os = "oxide-kernel")]
            super::tcp_rx_trace::deliver(hdr.dst_port, _pre_len, _post_len,
                entry.poll_subs.sleep().has_waiters());
            #[cfg(not(target_os = "oxide-kernel"))]
            let _ = post_state;
            entry.poll_subs.sleep().wake_all();
            {
                let slot = entry.poll_subs.lock().clone();
                if let Some(weak) = slot {
                    if let Some(s) = weak.upgrade() { s.notify(); }
                }
            }
            return Ok(());
        }
        // B1618: the passive-open branch lives in its own function so its locals —
        // a whole `TcpConn`, the child filter/PMTU arcs, the reuseport bucket — do not
        // share a frame with the established-connection branch above, which is the one
        // that continues into transmit. Linux splits the same way (`noinline_for_stack`).
        self.deliver_tcp_to_listener(net_ns, iface, src_ip, dst_ip, seg, packet, &hdr, key,
            &tables, hop, ipv6)
    }}

