fn queued_mobile_join_roster_destination(queued: &QueuedJoinRoster) -> Result<PeerIdentity> {
    let recipient = normalize_nostr_pubkey(&queued.recipient_npub)?;
    queued.join_roster.signed_roster.verify()?;
    let roster = queued.join_roster.signed_roster.roster()?;
    if !roster
        .devices
        .iter()
        .chain(roster.admins.iter())
        .any(|participant| participant == &recipient)
    {
        return Err(anyhow!(
            "queued join-roster recipient is not in the signed roster"
        ));
    }
    let peer = FipsMeshPeerConfig::from_participant_pubkey(&recipient, Vec::new())?;
    PeerIdentity::from_npub(&peer.endpoint_npub)
        .with_context(|| format!("invalid FIPS endpoint identity {}", peer.endpoint_npub))
}

async fn watch_mobile_queued_join_rosters(
    state_control: FipsControlTcpSender,
    config_path: Option<PathBuf>,
    initial: Vec<QueuedJoinRoster>,
    mut changes: Option<join_roster_watch::JoinRosterWatch>,
) {
    let mut started = HashSet::new();
    let mut discovered = initial;
    loop {
        if let Some(config_path) = config_path.as_deref() {
            discovered.extend(
                load_join_rosters(config_path)
                    .into_iter()
                    .map(|(_, queued)| queued),
            );
        }
        for queued in discovered.drain(..) {
            let delivery_key = (
                queued.recipient_npub.clone(),
                queued.join_roster.signed_roster.artifact_hash(),
            );
            if !started.insert(delivery_key) {
                continue;
            }
            let destination = match queued_mobile_join_roster_destination(&queued) {
                Ok(destination) => destination,
                Err(error) => {
                    tracing::warn!(
                        ?error,
                        recipient = %queued.recipient_npub,
                        "mobile: ignoring invalid queued join approval"
                    );
                    continue;
                }
            };
            let state_control = state_control.clone();
            let config_path = config_path.clone();
            tokio::spawn(async move {
                deliver_mobile_queued_join_roster(
                    &state_control,
                    destination,
                    config_path.as_deref(),
                    queued,
                )
                .await;
            });
        }
        let Some(changes) = changes.as_mut() else {
            return;
        };
        if let Err(error) = changes.changed().await {
            tracing::error!(?error, "mobile: failed to watch queued join approvals");
            return;
        }
    }
}

async fn deliver_mobile_queued_join_roster(
    state_control: &FipsControlTcpSender,
    destination: PeerIdentity,
    config_path: Option<&Path>,
    mut queued: QueuedJoinRoster,
) {
    // Keep one receipt subscription alive across the user-visible join
    // window. Short outer attempts leave a gap while retrying in which the
    // exact receipt can arrive unnoticed even though the joiner applied the
    // roster. The reliable sender retransmits internally while this continuous
    // subscription is open.
    const DELIVERY_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
    const DELIVERY_RETRY_DELAY: Duration = Duration::from_millis(250);

    let outbox_path = config_path.and_then(|config_path| {
        let event_id = queued.join_roster.signed_roster.artifact_hash();
        load_join_rosters(config_path)
            .into_iter()
            .find(|(_, candidate)| {
                candidate.recipient_npub == queued.recipient_npub
                    && candidate.join_roster.signed_roster.artifact_hash() == event_id
            })
            .map(|(path, _)| path)
    });

    loop {
        let now = unix_timestamp();
        if join_roster_delivery_expired(&queued, now) {
            if let Some(path) = outbox_path.as_deref()
                && let Err(error) = fs::remove_file(path)
            {
                tracing::warn!(?error, "mobile: failed to remove expired join approval");
            }
            return;
        }
        if let Some(path) = outbox_path.as_deref()
            && let Err(error) = record_join_roster_attempt(path, &mut queued, now)
        {
            tracing::warn!(?error, "mobile: failed to record join approval attempt");
        }
        match send_join_roster_with_receipt(
            state_control,
            destination,
            &queued.join_roster,
            DELIVERY_ATTEMPT_TIMEOUT,
        )
        .await
        {
            Ok(_) => {
                if let Some(path) = outbox_path.as_deref()
                    && let Err(error) =
                        nostr_vpn_core::join_delivery::complete_join_roster_delivery(path, &queued)
                {
                    tracing::warn!(?error, "mobile: failed to consume delivered join approval");
                }
                return;
            }
            Err(error) => {
                tracing::warn!(
                    ?error,
                    recipient = %queued.recipient_npub,
                    "mobile: join approval not yet acknowledged; retrying"
                );
                tokio::time::sleep(DELIVERY_RETRY_DELAY).await;
            }
        }
    }
}

fn mobile_lan_discovery_scope(network_id: &str) -> String {
    nostr_vpn_core::fips_discovery::fips_lan_discovery_scope(network_id)
}

fn mobile_wg_inbound_source_allowed(
    packet: &[u8],
    mesh_addr: Option<Ipv4Addr>,
    exit_dns_nat: Option<&MobileExitDnsNat>,
) -> bool {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return false;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    if ipv4_is_mesh_tunnel_ip(src)
        || Some(src) == mesh_addr
        || exit_dns_nat.is_some_and(|nat| src == nat.local_dns_server)
        || src.is_loopback()
        || src.is_link_local()
        || src.is_unspecified()
        || src.is_multicast()
        || src.is_broadcast()
    {
        return false;
    }
    true
}

fn map_mobile_wg_inbound_packet(
    endpoint: &FipsEndpoint,
    packet: &[u8],
    wg_addr: Option<Ipv4Addr>,
    mesh_addr: Option<Ipv4Addr>,
    exit_dns_nat: Option<&MobileExitDnsNat>,
) -> Option<MobileInboundPacket> {
    if !mobile_wg_inbound_source_allowed(packet, mesh_addr, exit_dns_nat) {
        return None;
    }
    let mut buf = endpoint.alloc_send_buffer(packet.len());
    buf.extend_from_slice(packet);
    if let (Some(wg), Some(mesh)) = (wg_addr, mesh_addr) {
        // `rewrite_ipv4_destination` updates IPv4 header and TCP/UDP
        // checksums incrementally (RFC 1624) without rescanning payload.
        if !rewrite_ipv4_destination(buf.as_mut_slice(), wg, mesh) {
            return None;
        }
        if let Some(exit_dns_nat) = exit_dns_nat {
            exit_dns_nat.rewrite_response(buf.as_mut_slice());
        }
    } else if let Some(exit_dns_nat) = exit_dns_nat {
        exit_dns_nat.rewrite_response(buf.as_mut_slice());
    }
    Some(MobileInboundPacket::Fips(buf))
}

struct MobileTunnelStarted {
    endpoint: Arc<FipsEndpoint>,
    // Production tasks receive clones of the sender before this struct is
    // built; the handle is retained only so tests can observe and inject
    // control frames.
    #[cfg(test)]
    state_control: FipsControlTcpSender,
    control_pubsub: Option<ControlPubsubFipsRuntime>,
    mesh: MobileMesh,
    presence: Arc<RwLock<HashMap<String, MobilePeerPresence>>>,
    config: Arc<RwLock<MobileTunnelConfig>>,
    peer_hints: Arc<RwLock<HashMap<String, Vec<FipsPeerAddressHint>>>>,
    app_config: Arc<RwLock<AppConfig>>,
    app_config_dirty: Arc<AtomicBool>,
    pending_join_roster_receipts: PendingJoinRosterReceipts,
    tun_counters: Arc<MobileTunAtomicCounters>,
    secure_dns: Option<SecureDnsResolver>,
    #[cfg(any(test, target_os = "android", target_os = "ios"))]
    outbound_tx: tokio_mpsc::Sender<Vec<FipsEndpointData>>,
    inbound_rx: tokio_mpsc::Receiver<Vec<MobileInboundPacket>>,
    tasks: Vec<JoinHandle<()>>,
    runtime_state_path: Option<PathBuf>,
    wg_upstream: Option<WgUpstreamRuntime>,
    #[cfg(target_os = "android")]
    wg_upstream_socket_fd: c_int,
}

#[cfg(test)]
impl MobileTunnelStarted {
    fn take_app_config_toml(&self) -> Result<String> {
        pending_app_config_toml(&self.app_config, &self.config, &self.app_config_dirty)
    }

    fn acknowledge_app_config_toml(&self, expected_toml: &str) -> Result<bool> {
        acknowledge_pending_app_config_toml(
            &self.app_config,
            &self.config,
            &self.app_config_dirty,
            &self.pending_join_roster_receipts,
            expected_toml,
        )
    }
}

async fn run_pending_join_roster_receipt_delivery(
    state_control: FipsControlTcpSender,
    pending: PendingJoinRosterReceipts,
) {
    // A successful FIPS-TCP send means the authenticated peer acknowledged the
    // complete record. Multi-hop delivery can cross one second under load, so
    // do not cancel that acknowledgement after the peer has already received
    // the idempotent receipt and leave its durable sidecar queued.
    const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
    const RETRY_DELAY: Duration = Duration::from_millis(250);

    loop {
        let receipts = match pending.committed_snapshot() {
            Ok(receipts) => receipts,
            Err(error) => {
                tracing::warn!(?error, "mobile: pending join receipt queue unavailable");
                return;
            }
        };
        if receipts.is_empty() {
            pending.changed.notified().await;
            continue;
        }

        // Each administrator has an independent connection. Retained receipts
        // for unreachable administrators must not delay a new approval.
        let mut sends = tokio::task::JoinSet::new();
        for (roster_event_id, destination) in receipts {
            let state_control = state_control.clone();
            sends.spawn(async move {
                let frame = FipsControlFrame::JoinRosterAck {
                    roster_event_id: roster_event_id.clone(),
                };
                let result =
                    tokio::time::timeout(ATTEMPT_TIMEOUT, state_control.send(destination, &frame)).await;
                (roster_event_id, destination, result)
            });
        }
        let mut retry_needed = false;
        while let Some(completed) = sends.join_next().await {
            let Ok((roster_event_id, destination, result)) = completed else {
                tracing::warn!("mobile: pending join receipt delivery task stopped unexpectedly");
                return;
            };
            match result {
                Ok(Ok(_)) => {
                    if let Err(error) =
                        pending.remove_delivered(&roster_event_id, destination)
                    {
                        tracing::warn!(
                            ?error,
                            "mobile: delivered join receipt could not be removed"
                        );
                        return;
                    }
                }
                Ok(Err(error)) => {
                    retry_needed = true;
                    if let Err(queue_error) =
                        pending.record_failed_attempt(&roster_event_id, destination)
                    {
                        tracing::warn!(
                            ?queue_error,
                            "mobile: failed join receipt attempt could not be recorded"
                        );
                        return;
                    }
                    tracing::warn!(
                        ?error,
                        %roster_event_id,
                        recipient = %destination.npub(),
                        "mobile: committed join receipt delivery failed; retrying"
                    );
                }
                Err(_) => {
                    retry_needed = true;
                    if let Err(error) =
                        pending.record_failed_attempt(&roster_event_id, destination)
                    {
                        tracing::warn!(
                            ?error,
                            "mobile: timed-out join receipt attempt could not be recorded"
                        );
                        return;
                    }
                    tracing::warn!(
                        %roster_event_id,
                        recipient = %destination.npub(),
                        "mobile: committed join receipt delivery timed out; retrying"
                    );
                }
            }
        }

        if retry_needed {
            tokio::select! {
                () = tokio::time::sleep(RETRY_DELAY) => {}
                () = pending.changed.notified() => {}
            }
        }
    }
}

#[cfg(any(target_os = "ios", test))]
fn pending_app_config_toml(
    app_config: &Arc<RwLock<AppConfig>>,
    config: &Arc<RwLock<MobileTunnelConfig>>,
    app_config_dirty: &AtomicBool,
) -> Result<String> {
    if !app_config_dirty.load(Ordering::Acquire) {
        return Ok(String::new());
    }
    let app = app_config
        .read()
        .map_err(|_| anyhow!("mobile app config lock poisoned"))?;
    let config_path = config
        .read()
        .map_err(|_| anyhow!("mobile FIPS config lock poisoned"))?
        .config_path
        .clone();
    let config_path = non_empty_path(&config_path).unwrap_or_else(|| PathBuf::from(""));
    persisted_app_config_toml(&app, &config_path)
}

#[cfg(any(target_os = "ios", test))]
fn acknowledge_pending_app_config_toml(
    app_config: &Arc<RwLock<AppConfig>>,
    config: &Arc<RwLock<MobileTunnelConfig>>,
    app_config_dirty: &AtomicBool,
    pending_join_roster_receipts: &PendingJoinRosterReceiptQueue,
    expected_toml: &str,
) -> Result<bool> {
    if !app_config_dirty.load(Ordering::Acquire) {
        return Ok(false);
    }
    // Hold the read locks through the acknowledgement so a newer roster
    // cannot be applied between comparing the snapshot and clearing dirty.
    let app = app_config
        .read()
        .map_err(|_| anyhow!("mobile app config lock poisoned"))?;
    let config_path = config
        .read()
        .map_err(|_| anyhow!("mobile FIPS config lock poisoned"))?
        .config_path
        .clone();
    let config_path = non_empty_path(&config_path).unwrap_or_else(|| PathBuf::from(""));
    let current_toml = persisted_app_config_toml(&app, &config_path)?;
    let expected: toml::Value =
        toml::from_str(expected_toml).context("failed to decode acknowledged mobile app config")?;
    let current: toml::Value =
        toml::from_str(&current_toml).context("failed to decode current mobile app config")?;
    if current != expected {
        return Ok(false);
    }
    pending_join_roster_receipts.mark_committed()?;
    app_config_dirty.store(false, Ordering::Release);
    Ok(true)
}

impl Drop for MobileTunnel {
    fn drop(&mut self) {
        #[cfg(target_os = "android")]
        let mut native_tun = self
            .native_tun
            .get_mut()
            .ok()
            .and_then(Option::take);
        #[cfg(target_os = "android")]
        if let Some(tun) = native_tun.as_mut() {
            tun.stop();
        }
        #[cfg(target_os = "ios")]
        let packet_flow = self
            .ios_packet_flow
            .get_mut()
            .ok()
            .and_then(Option::take);
        let _ = self.inbound_rx.get_mut().ok().and_then(Option::take);
        for task in &self.tasks {
            task.abort();
        }
        let tasks = std::mem::take(&mut self.tasks);
        let endpoint = self.endpoint.take();
        let control_pubsub = self.control_pubsub.take();
        let wg_upstream = self.wg_upstream.take();
        self.runtime.block_on(async move {
            #[cfg(target_os = "ios")]
            if let Some(packet_flow) = packet_flow {
                packet_flow.shutdown().await;
            }
            for task in tasks {
                let _ = task.await;
            }
            if let Some(wg) = wg_upstream {
                wg.shutdown().await;
            }
            if let Some(pubsub) = control_pubsub {
                pubsub.stop().await;
            }
            if let Some(endpoint) = endpoint {
                let _ = endpoint.shutdown().await;
            }
        });
        #[cfg(target_os = "android")]
        if let Some(mut tun) = native_tun {
            tun.join();
        }
        if let Some(path) = self.runtime_state_path.take()
            && let Err(error) = fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(?error, "mobile: failed to remove runtime state");
        }
    }
}

fn mobile_current_signed_roster(
    app_config: &Arc<RwLock<AppConfig>>,
    config_path: Option<&Path>,
    launch_signed_roster: Option<&SignedRoster>,
) -> Result<Option<SignedRoster>> {
    let app = app_config
        .read()
        .map_err(|_| anyhow!("mobile app config lock poisoned"))?;
    let Some(network) = app.active_network_opt() else {
        return Ok(None);
    };
    let network_id = normalize_runtime_network_id(&network.network_id);
    let signed_by = normalize_nostr_pubkey(&network.shared_roster_signed_by).unwrap_or_default();
    if network_id.is_empty() || signed_by.is_empty() || network.shared_roster_updated_at == 0 {
        return Ok(None);
    }
    if let Some(signed_roster) = launch_signed_roster
        && signed_roster.verify().is_ok()
        && signed_roster.network_id()? == network_id
        && signed_roster.signed_at() == network.shared_roster_updated_at
        && signed_roster.signer_pubkey_hex()? == signed_by
    {
        return Ok(Some(signed_roster.clone()));
    }
    let Some(config_path) = config_path else {
        return Ok(None);
    };
    let store = nostr_vpn_core::signed_rosters::load_signed_rosters(&signed_rosters_file_path(
        config_path,
    ))?;
    let Some(signed_roster) = store.latest_for(&network_id).cloned() else {
        return Ok(None);
    };
    if signed_roster.signed_at() != network.shared_roster_updated_at {
        return Ok(None);
    }
    if signed_roster.signer_pubkey_hex()? != signed_by {
        return Ok(None);
    }
    Ok(Some(signed_roster))
}

fn mobile_connected_roster_peers(
    mesh: &MobileMesh,
    presence: &Arc<RwLock<HashMap<String, MobilePeerPresence>>>,
) -> Result<HashSet<String>> {
    let now = unix_timestamp();
    let peers = mobile_mesh_snapshot(mesh)?.peer_pubkeys();
    let presence = presence
        .read()
        .map_err(|_| anyhow!("mobile FIPS presence lock poisoned"))?;
    Ok(peers
        .into_iter()
        .filter(|participant| {
            presence
                .get(participant)
                .and_then(|entry| entry.last_seen_at)
                .is_some_and(|last_seen_at| {
                    mobile_timestamp_within_grace(now, last_seen_at, MOBILE_PEER_ONLINE_GRACE_SECS)
                })
        })
        .collect())
}

fn pending_mobile_join_request_frame(
    config: &MobileTunnelConfig,
) -> Result<Option<(String, FipsControlFrame)>> {
    if config.pending_join_request_recipient.trim().is_empty()
        || config.pending_join_requested_at == 0
        || config.network_id.trim().is_empty()
    {
        return Ok(None);
    }
    let recipient = FipsMeshPeerConfig::from_participant_pubkey(
        &config.pending_join_request_recipient,
        Vec::new(),
    )?;
    let frame = FipsControlFrame::JoinRequest {
        requested_at: config.pending_join_requested_at,
        request: MeshJoinRequest {
            network_id: normalize_runtime_network_id(&config.network_id),
            join_secret: config.pending_join_secret.trim().to_string(),
            requester_node_name: config.node_name.trim().to_string(),
        },
    };
    Ok(Some((recipient.endpoint_npub, frame)))
}
