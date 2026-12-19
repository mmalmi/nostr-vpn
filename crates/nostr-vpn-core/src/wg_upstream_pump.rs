fn adaptive_timer_tick(
    session_established: bool,
    consecutive_decap_errors: u32,
    last_activity: Instant,
    persistent_keepalive_secs: u16,
) -> Duration {
    if !session_established || consecutive_decap_errors > 0 {
        return HANDSHAKE_TIMER_TICK;
    }
    if last_activity.elapsed() < IDLE_TRANSITION_WINDOW {
        return ACTIVE_TIMER_TICK;
    }
    if persistent_keepalive_secs > 0 {
        IDLE_TIMER_TICK.min(Duration::from_secs(u64::from(persistent_keepalive_secs)))
    } else {
        IDLE_TIMER_TICK
    }
}

fn self_keepalive_due(last_outbound: Instant, last_outbound_wall: SystemTime) -> bool {
    last_outbound.elapsed() >= SELF_KEEPALIVE_INTERVAL
        || last_outbound_wall
            .elapsed()
            .is_ok_and(|elapsed| elapsed >= SELF_KEEPALIVE_INTERVAL)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_pump<InP, OutP, Alloc>(
    mut tunn: Tunn,
    udp: Arc<UdpSocket>,
    upstream: SocketAddr,
    mut tun_in_rx: Option<mpsc::Receiver<Vec<InP>>>,
    tun_out_tx: Option<mpsc::Sender<Vec<OutP>>>,
    handshake: Arc<HandshakeState>,
    mut control_rx: mpsc::UnboundedReceiver<WgUpstreamCommand>,
    persistent_keepalive_secs: u16,
    alloc_out: Alloc,
) where
    InP: AsRef<[u8]>,
    Alloc: Fn(&[u8]) -> Option<OutP>,
{
    log_android_info(&format!(
        "wg-upstream: run_pump starting, upstream={upstream}"
    ));

    let mut udp_buf = vec![0u8; MAX_WG_PACKET];
    let mut out = vec![0u8; MAX_WG_PACKET];
    match tunn.format_handshake_initiation(&mut out, false) {
        TunnResult::WriteToNetwork(packet) => {
            let len = packet.len();
            match send_udp_datagram(&udp, packet, upstream).await {
                Ok(()) => log_android_info(&format!(
                    "wg-upstream: initial handshake init sent ({len} bytes to {upstream})"
                )),
                Err(error) => {
                    log_android_warn(&format!(
                        "wg-upstream: initial handshake send failed: {error}"
                    ));
                    tracing::warn!(?error, "wg-upstream: initial handshake send failed");
                }
            }
        }
        _ => {
            log_android_info("wg-upstream: format_handshake_initiation returned non-WriteToNetwork")
        }
    }

    // Recovery state: when boringtun's `update_timers` mysteriously
    // declines to send a keepalive (observed on iOS — session goes
    // idle, no keepalive fires, eventually decap returns
    // NoCurrentSession), force a re-handshake ourselves.
    let mut consecutive_decap_errors: u32 = 0;
    let mut session_established = false;
    // The initial initiation above is not a forced one, so None until one fires.
    let mut last_forced_handshake: Option<Instant> = None;
    let mut last_activity = Instant::now();
    let mut last_outbound_network = Instant::now();
    let mut last_outbound_network_wall = SystemTime::now();
    let timer = tokio::time::sleep(HANDSHAKE_TIMER_TICK);
    tokio::pin!(timer);
    let mut tun_out_batch: Vec<OutP> = Vec::with_capacity(WG_UDP_RX_BATCH);
    let mut exit_flows = crate::paid_route_accounting::ExitFlowFilter::default();

    loop {
        tokio::select! {
            _ = &mut timer => {
                tun_out_batch.clear();
                let batch_now = Instant::now();
                let needs_drain = {
                    let result = tunn.update_timers(&mut out);
                    let needs_drain = matches!(result, TunnResult::WriteToNetwork(_));
                    handle_tunn_result(
                        &result,
                        &udp,
                        upstream,
                        tun_out_tx.as_ref(),
                        &mut tun_out_batch,
                        &mut exit_flows,
                        batch_now,
                        &alloc_out,
                    ).await;
                    needs_drain
                };
                if needs_drain {
                    drain_decapsulate(
                        &mut tunn,
                        &udp,
                        upstream,
                        tun_out_tx.as_ref(),
                        &mut out,
                        &mut tun_out_batch,
                        &mut exit_flows,
                        batch_now,
                        &alloc_out,
                    ).await;
                }
                if !flush_tun_out_batch(tun_out_tx.as_ref(), &mut tun_out_batch).await {
                    break;
                }
                refresh_handshake_state(&tunn, &handshake, &mut session_established, false);

                // Belt-and-braces keepalive: after 20s without any outbound
                // WireGuard transport traffic (including after iOS wake from
                // suspend where monotonic clocks may pause), push a 0-byte
                // plaintext through encapsulate(). Real outbound data resets
                // this timer so active streams emit zero extra keepalives.
                if session_established
                    && self_keepalive_due(last_outbound_network, last_outbound_network_wall)
                {
                    last_outbound_network = batch_now;
                    last_outbound_network_wall = SystemTime::now();
                    let ka_result = tunn.encapsulate(&[], &mut out);
                    handle_tunn_result(
                        &ka_result,
                        &udp,
                        upstream,
                        tun_out_tx.as_ref(),
                        &mut tun_out_batch,
                        &mut exit_flows,
                        batch_now,
                        &alloc_out,
                    ).await;
                    if !flush_tun_out_batch(tun_out_tx.as_ref(), &mut tun_out_batch).await {
                        break;
                    }
                }

                let next_tick = adaptive_timer_tick(
                    session_established,
                    consecutive_decap_errors,
                    last_activity,
                    persistent_keepalive_secs,
                );
                timer.as_mut().reset(tokio::time::Instant::now() + next_tick);
            }
            received = udp.recv_from(&mut udp_buf) => {
                tun_out_batch.clear();
                let first = match received {
                    Ok(received) => received,
                    Err(error) => {
                        log_android_warn(&format!("wg-upstream: udp recv failed: {error}"));
                        tracing::warn!(?error, "wg-upstream: udp recv failed");
                        continue;
                    }
                };

                let batch_now = Instant::now();
                let mut current = Some(first);
                let mut processed = 0usize;
                let mut had_rx_activity = false;
                let mut had_control_reply = false;
                while let Some((len, source)) = current.take() {
                    let needs_drain = {
                        let result =
                            tunn.decapsulate(Some(source.ip()), &udp_buf[..len], &mut out);
                        let is_network_reply = matches!(result, TunnResult::WriteToNetwork(_));
                        let completed_handshake_receiver = is_network_reply
                            .then(|| completed_handshake_receiver_index(&udp_buf[..len], &result))
                            .flatten();
                        match &result {
                            TunnResult::Done => {
                                consecutive_decap_errors = 0;
                                had_rx_activity = true;
                            }
                            TunnResult::Err(error) => {
                                // Only a missing session counts toward a re-handshake; junk stays neutral.
                                if matches!(error, WireGuardError::NoCurrentSession) {
                                    consecutive_decap_errors =
                                        consecutive_decap_errors.saturating_add(1);
                                    log_android_warn(&format!(
                                        "wg-upstream: decap err {error:?} (run={consecutive_decap_errors})"
                                    ));
                                }
                            }
                            _ => {
                                consecutive_decap_errors = 0;
                                had_rx_activity = true;
                            }
                        }
                        handle_tunn_result(
                            &result,
                            &udp,
                            upstream,
                            tun_out_tx.as_ref(),
                            &mut tun_out_batch,
                            &mut exit_flows,
                            batch_now,
                            &alloc_out,
                        ).await;
                        if let Some(receiver_index) = completed_handshake_receiver {
                            record_completed_handshake(
                                &tunn,
                                &handshake,
                                &mut session_established,
                                receiver_index,
                            );
                            last_outbound_network = batch_now;
                            last_outbound_network_wall = SystemTime::now();
                        }
                        if is_network_reply {
                            had_control_reply = true;
                        }
                        is_network_reply
                    };
                    if needs_drain {
                        drain_decapsulate(
                            &mut tunn,
                            &udp,
                            upstream,
                            tun_out_tx.as_ref(),
                            &mut out,
                            &mut tun_out_batch,
                            &mut exit_flows,
                            batch_now,
                            &alloc_out,
                        ).await;
                    }
                    processed += 1;
                    if processed >= WG_UDP_RX_BATCH || tun_out_batch.len() >= WG_UDP_RX_BATCH {
                        break;
                    }
                    match udp.try_recv_from(&mut udp_buf) {
                        Ok(next) => current = Some(next),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(error) => {
                            log_android_warn(&format!("wg-upstream: udp recv failed: {error}"));
                            tracing::warn!(?error, "wg-upstream: udp recv failed");
                            break;
                        }
                    }
                }

                if !flush_tun_out_batch(tun_out_tx.as_ref(), &mut tun_out_batch).await {
                    break;
                }
                if had_rx_activity {
                    last_activity = batch_now;
                }
                if !session_established || had_control_reply {
                    refresh_handshake_state(&tunn, &handshake, &mut session_established, false);
                }

                // Force a re-handshake when the session is gone, at most once per window.
                if consecutive_decap_errors >= 5
                    && last_forced_handshake
                        .is_none_or(|at| at.elapsed() >= FORCED_HANDSHAKE_MIN_INTERVAL)
                {
                    log_android_warn(
                        "wg-upstream: forcing re-handshake after persistent decap errors",
                    );
                    consecutive_decap_errors = 0;
                    last_forced_handshake = Some(Instant::now());
                    if let TunnResult::WriteToNetwork(packet) =
                        tunn.format_handshake_initiation(&mut out, true)
                    {
                        let _ = send_udp_datagram(&udp, packet, upstream).await;
                    }
                    timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + HANDSHAKE_TIMER_TICK);
                }
            }
            packets = recv_tun_packets(&mut tun_in_rx) => {
                let Some(first_batch) = packets else {
                    break;
                };
                tun_out_batch.clear();
                let batch_now = Instant::now();
                let mut sent_packets = 0usize;
                let mut sent_transport = false;
                let mut current_batch = Some(first_batch);
                while let Some(packets) = current_batch.take() {
                    for packet in packets {
                        let slice = packet.as_ref();
                        let len = slice.len();
                        if len > 0 {
                            exit_flows.note_outbound_at([0; 16], slice, batch_now);
                        }
                        let result = tunn.encapsulate(slice, &mut out);
                        match &result {
                            TunnResult::Err(error) => {
                                log_android_warn(&format!("wg-upstream: encap err {error:?}"));
                            }
                            TunnResult::WriteToNetwork(_) => {
                                sent_transport = true;
                            }
                            _ => {}
                        }
                        handle_tunn_result(
                            &result,
                            &udp,
                            upstream,
                            tun_out_tx.as_ref(),
                            &mut tun_out_batch,
                            &mut exit_flows,
                            batch_now,
                            &alloc_out,
                        ).await;
                        sent_packets += 1;
                    }
                    if sent_packets >= WG_TUN_TX_BATCH_MAX {
                        break;
                    }
                    if let Some(rx) = tun_in_rx.as_mut() {
                        match rx.try_recv() {
                            Ok(next) => current_batch = Some(next),
                            Err(_) => break,
                        }
                    }
                }
                if sent_transport {
                    last_activity = batch_now;
                    last_outbound_network = batch_now;
                    last_outbound_network_wall = SystemTime::now();
                }
                if !flush_tun_out_batch(tun_out_tx.as_ref(), &mut tun_out_batch).await {
                    break;
                }
            }
            Some(command) = control_rx.recv() => {
                match command {
                    WgUpstreamCommand::ForceHandshake { response } => {
                        let result =
                            force_new_handshake(&mut tunn, &udp, upstream, &mut out).await;
                        let _ = response.send(result);
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + HANDSHAKE_TIMER_TICK);
                    }
                    #[cfg(target_os = "macos")]
                    WgUpstreamCommand::RebindInterface {
                        interface_index,
                        response,
                    } => {
                        let result = rebind_and_force_new_handshake(
                            &mut tunn,
                            &udp,
                            upstream,
                            interface_index,
                            &mut out,
                        ).await;
                        let _ = response.send(result);
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + HANDSHAKE_TIMER_TICK);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
async fn rebind_and_force_new_handshake(
    tunn: &mut Tunn,
    udp: &UdpSocket,
    upstream: SocketAddr,
    interface_index: u32,
    out: &mut [u8],
) -> Result<u32> {
    bind_apple_udp_socket_to_interface(raw_udp_socket_fd(udp), upstream, interface_index)?;
    force_new_handshake(tunn, udp, upstream, out).await
}

async fn force_new_handshake(
    tunn: &mut Tunn,
    udp: &UdpSocket,
    upstream: SocketAddr,
    out: &mut [u8],
) -> Result<u32> {
    let packet = match tunn.format_handshake_initiation(out, true) {
        TunnResult::WriteToNetwork(packet) => packet,
        TunnResult::Err(error) => {
            return Err(anyhow!("format forced WG handshake: {error:?}"));
        }
        _ => return Err(anyhow!("forced WG handshake produced no network packet")),
    };
    let receiver_index = handshake_initiation_sender_index(packet)
        .ok_or_else(|| anyhow!("forced WG handshake produced an invalid initiation"))?;
    udp.send_to(packet, upstream)
        .await
        .with_context(|| format!("send forced WG handshake to {upstream}"))?;
    Ok(receiver_index)
}

async fn send_udp_datagram(
    udp: &UdpSocket,
    packet: &[u8],
    upstream: SocketAddr,
) -> std::io::Result<()> {
    match udp.try_send_to(packet, upstream) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            udp.send_to(packet, upstream).await.map(|_| ())
        }
        Err(error) => Err(error),
    }
}

async fn recv_tun_packets<InP>(
    tun_in_rx: &mut Option<mpsc::Receiver<Vec<InP>>>,
) -> Option<Vec<InP>> {
    match tun_in_rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

fn refresh_handshake_state(
    tunn: &Tunn,
    handshake: &Arc<HandshakeState>,
    session_established: &mut bool,
    completed_handshake: bool,
) -> (Option<Duration>, bool) {
    let (age, _, _, _, _) = tunn.stats();
    let is_live = age.is_some();
    let became_live = !*session_established && is_live;
    if *session_established != is_live {
        *session_established = is_live;
        handshake.has_session.store(is_live, Ordering::Release);
    }
    let newly_completed = completed_handshake && is_live;
    if became_live || newly_completed {
        handshake.completed.notify_waiters();
    }
    (age, newly_completed)
}

fn record_completed_handshake(
    tunn: &Tunn,
    handshake: &Arc<HandshakeState>,
    session_established: &mut bool,
    receiver_index: u32,
) {
    let (age, completed) =
        refresh_handshake_state(tunn, handshake, session_established, true);
    if completed {
        handshake
            .last_completed_receiver_index
            .store(u64::from(receiver_index) + 1, Ordering::Release);
        handshake.completed.notify_waiters();
        log_android_info(&format!("wg-upstream: handshake completed, age={age:?}"));
    }
}

fn completed_handshake_receiver_index(incoming: &[u8], result: &TunnResult<'_>) -> Option<u32> {
    let TunnResult::WriteToNetwork(outgoing) = result else {
        return None;
    };
    let receiver_index = match Tunn::parse_incoming_packet(incoming).ok()? {
        Packet::HandshakeResponse(response) => response.receiver_idx,
        _ => return None,
    };
    matches!(
        Tunn::parse_incoming_packet(outgoing),
        Ok(Packet::PacketData(_))
    )
    .then_some(receiver_index)
}

fn handshake_initiation_sender_index(packet: &[u8]) -> Option<u32> {
    if !matches!(
        Tunn::parse_incoming_packet(packet),
        Ok(Packet::HandshakeInit(_))
    ) {
        return None;
    }
    packet
        .get(4..8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
}

#[allow(clippy::too_many_arguments)]
async fn handle_tunn_result<OutP, Alloc>(
    result: &TunnResult<'_>,
    udp: &Arc<UdpSocket>,
    upstream: SocketAddr,
    tun_out_tx: Option<&mpsc::Sender<Vec<OutP>>>,
    tun_out_batch: &mut Vec<OutP>,
    exit_flows: &mut crate::paid_route_accounting::ExitFlowFilter,
    now: Instant,
    alloc_out: &Alloc,
) where
    Alloc: Fn(&[u8]) -> Option<OutP>,
{
    match result {
        TunnResult::Done => {}
        TunnResult::Err(error) => {
            log_android_warn(&format!("wg-upstream: tunn error {error:?}"));
        }
        TunnResult::WriteToNetwork(packet) => {
            if let Err(error) = send_udp_datagram(udp, packet, upstream).await {
                log_android_warn(&format!(
                    "wg-upstream: udp send failed ({} bytes): {error}",
                    packet.len()
                ));
                tracing::warn!(?error, "wg-upstream: udp send failed");
            }
        }
        TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
            let len = packet.len();
            if !exit_flows.admits_tracked_inbound_at([0; 16], packet, now) {
                return;
            }
            if tun_out_tx.is_some() {
                if let Some(mapped) = alloc_out(packet) {
                    tun_out_batch.push(mapped);
                }
            } else {
                log_android_warn(&format!(
                    "wg-upstream: dropped {len}-byte plaintext (no tun_out_tx)"
                ));
            }
        }
    }
}

async fn flush_tun_out_batch<OutP>(
    tun_out_tx: Option<&mpsc::Sender<Vec<OutP>>>,
    packets: &mut Vec<OutP>,
) -> bool {
    if packets.is_empty() {
        return true;
    }
    let Some(tx) = tun_out_tx else {
        packets.clear();
        return true;
    };
    let next_batch = Vec::with_capacity(packets.capacity());
    let batch = std::mem::replace(packets, next_batch);
    if let Err(error) = tx.send(batch).await {
        log_android_warn(&format!("wg-upstream: tun_out batch send failed: {error}"));
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn drain_decapsulate<OutP, Alloc>(
    tunn: &mut Tunn,
    udp: &Arc<UdpSocket>,
    upstream: SocketAddr,
    tun_out_tx: Option<&mpsc::Sender<Vec<OutP>>>,
    out: &mut [u8],
    tun_out_batch: &mut Vec<OutP>,
    exit_flows: &mut crate::paid_route_accounting::ExitFlowFilter,
    now: Instant,
    alloc_out: &Alloc,
) where
    Alloc: Fn(&[u8]) -> Option<OutP>,
{
    loop {
        let result = tunn.decapsulate(None, &[], out);
        match &result {
            TunnResult::Done | TunnResult::Err(_) => return,
            _ => {
                handle_tunn_result(
                    &result,
                    udp,
                    upstream,
                    tun_out_tx,
                    tun_out_batch,
                    exit_flows,
                    now,
                    alloc_out,
                )
                .await
            }
        }
    }
}
