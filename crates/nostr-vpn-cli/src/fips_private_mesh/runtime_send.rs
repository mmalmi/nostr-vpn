impl FipsPrivateMeshRuntime {
    pub(crate) async fn bind_with_config_scoped(
        identity_nsec: impl Into<String>,
        scope: Option<String>,
        peers: Vec<FipsMeshPeerConfig>,
        config: Config,
        local_allowed_ips: Vec<String>,
        local_tunnel_ips: Vec<IpAddr>,
        paid_route_admissions: Vec<FipsPaidRouteAdmission>,
    ) -> Result<Self> {
        let scope = scope
            .map(|scope| scope.trim().to_string())
            .filter(|s| !s.is_empty());
        // The FIPS builder applies discovery_scope to Nostr only for its
        // default empty connectivity config. Explicit configs keep their app.
        let mut pubsub_endpoint_config =
            crate::control_pubsub_runtime::ControlPubsubEndpointConfig::from(&config);
        pubsub_endpoint_config.advert_app = match scope.as_ref() {
            Some(scope) if !config.node.discovery.nostr.enabled && config.transports.is_empty() => {
                scope.clone()
            }
            _ => config.node.discovery.nostr.app.clone(),
        };
        let mut endpoint_builder = FipsEndpoint::builder()
            .config(config)
            .identity_nsec(identity_nsec)
            .local_rendezvous()
            .without_system_tun();
        #[cfg(target_os = "linux")]
        if let Some(network) = crate::linux_host_network::current() {
            endpoint_builder = endpoint_builder.host_network(network);
        }
        if let Some(scope) = scope {
            endpoint_builder = endpoint_builder.discovery_scope(scope);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "openbsd",
            target_os = "windows"
        ))]
        let (endpoint, direct_endpoint_rx) = endpoint_builder
            .bind_with_direct_receiver()
            .await
            .context("failed to bind embedded FIPS endpoint")?;
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "openbsd",
            target_os = "windows"
        ))]
        let endpoint = Arc::new(endpoint);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "openbsd",
            target_os = "windows"
        )))]
        let endpoint = Arc::new(endpoint_builder
            .bind()
            .await
            .context("failed to bind embedded FIPS endpoint")?);
        let peer_identities = peer_identity_map(&peers);
        let mut mesh = FipsMeshRuntime::with_local_routes_and_paid_route_admissions(
            peers,
            local_allowed_ips,
            paid_route_admissions,
        );
        mesh.set_local_host_ips(local_host_interface_ips());
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "openbsd"))]
        let local_tunnel_ips = local_tunnel_ips.into_iter().collect();
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "openbsd")))]
        let _ = local_tunnel_ips;
        let peer_activity = peer_activity_map(&mesh.peer_pubkeys(), None);

        Ok(Self {
            endpoint,
            pubsub_endpoint_config,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "openbsd",
                target_os = "windows"
            ))]
            direct_endpoint_rx,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "openbsd"))]
            local_tunnel_ips,
            mesh: ArcSwap::from_pointee(mesh),
            mesh_generation: AtomicU64::new(0),
            #[cfg(feature = "paid-exit")]
            credit: Default::default(),
            #[cfg(feature = "paid-exit")]
            credit_policy: Default::default(),
            peer_activity: ArcSwap::from_pointee(peer_activity),
            peer_identities: ArcSwap::from_pointee(peer_identities),
            presence: RwLock::new(HashMap::new()),
            link_status: RwLock::new(HashMap::new()),
            other_link_status: RwLock::new(HashMap::new()),
            peer_capabilities: RwLock::new(HashMap::new()),
            #[cfg(feature = "paid-exit")]
            paid_route_accounting: FipsPaidRouteAccountingCell::default(),
            #[cfg(feature = "paid-exit")]
            candidate_probe: Default::default(),
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn blocking_send_tunnel_packet_batch_owned_with_capacity(
        &self,
        packets: Vec<FipsEndpointData>,
        turn_capacity: usize,
        runs: &mut Vec<FipsEndpointIdentitySendRun>,
    ) -> Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }

        let input_packets = packets.len();
        let mesh = self.mesh.load();
        let peer_identities = self.peer_identities.load();
        #[cfg(feature = "paid-exit")]
        let probe = self.candidate_probe.load();
        let mut routed_packets = 0usize;
        let mut cached_destination_peer: Option<(IpAddr, RoutedFipsPeer<'_>)> = None;

        runs.clear();
        {
            let _t = crate::pipeline_profile::Timer::start(crate::pipeline_profile::Stage::MeshRoute);
            for packet in packets {
                #[cfg(feature = "paid-exit")]
                if let Some(flow) = probe.as_deref().filter(|f| f.matches_outbound(&packet)) {
                    runs.push(flow.send_run(self, packet)?);
                    routed_packets += 1;
                    continue;
                }
                let Some((_, destination)) = packet_endpoints(&packet) else {
                    continue;
                };
                let peer = if let Some((cached_dest, peer)) = cached_destination_peer.as_ref()
                    && *cached_dest == destination
                {
                    *peer
                } else {
                    let Some(peer) = mesh.route_outbound_destination_peer(destination) else {
                        continue;
                    };
                    cached_destination_peer = Some((destination, peer));
                    peer
                };
                if peer.via_default_route {
                    mesh.note_cached_exit_outbound(*peer.endpoint_node_addr, &packet);
                } else if let Some(key) = peer.participant_pubkey_bytes {
                    mesh.note_cached_policy_outbound(key, &packet);
                }
                routed_packets += 1;
                let participant_key = peer.participant_pubkey_bytes.copied();
                #[cfg(feature = "paid-exit")]
                self.note_paid_route_outbound_packet(
                    Some(peer.participant_pubkey),
                    peer.participant_pubkey_bytes,
                    &packet,
                )?;
                Self::push_endpoint_send_run(
                    runs,
                    &peer_identities,
                    peer.participant_pubkey,
                    participant_key,
                    peer.endpoint_node_addr,
                    packet,
                );
            }
        }
        drop(peer_identities);
        drop(mesh);

        crate::pipeline_profile::record_mesh_send_batch(
            input_packets,
            routed_packets,
            runs.len(),
            turn_capacity,
        );

        let _t =
            crate::pipeline_profile::Timer::start(crate::pipeline_profile::Stage::MeshEndpointSend);
        self.blocking_send_endpoint_send_runs(runs.drain(..))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "openbsd"))]
    fn blocking_send_tun_pipeline_packet_turn<I>(
        &self,
        packets: I,
        turn_capacity: usize,
        runs: &mut Vec<FipsEndpointIdentitySendRun>,
    ) -> Result<usize>
    where
        I: IntoIterator<Item = TunPipelinePacket>,
    {
        self.build_tun_pipeline_send_runs(packets, turn_capacity, runs)?;
        let _t =
            crate::pipeline_profile::Timer::start(crate::pipeline_profile::Stage::MeshEndpointSend);
        self.blocking_send_endpoint_send_runs(runs.drain(..))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "openbsd"))]
    fn build_tun_pipeline_send_runs<I>(
        &self,
        packets: I,
        turn_capacity: usize,
        runs: &mut Vec<FipsEndpointIdentitySendRun>,
    ) -> Result<()>
    where
        I: IntoIterator<Item = TunPipelinePacket>,
    {
        let mut packets = packets.into_iter();
        let Some(first_packet) = packets.next() else {
            return Ok(());
        };

        debug_assert!(runs.is_empty());
        let mesh = self.mesh.load();
        let peer_identities = self.peer_identities.load();
        #[cfg(feature = "paid-exit")]
        let probe = self.candidate_probe.load();
        let mut input_packets = 0usize;
        let mut routed_packets = 0usize;
        let mut cached_destination_peer = None;
        let packet_debug = fips_unix_packet_debug_enabled();

        {
            let _t = crate::pipeline_profile::Timer::start(crate::pipeline_profile::Stage::MeshRoute);
            let mut packets = std::iter::once(first_packet).chain(packets).peekable();
            while let Some(packet) = packets.next() {
                input_packets = input_packets.saturating_add(1);
                #[cfg(feature = "paid-exit")]
                let paid_probe_inactive = probe.is_none();
                #[cfg(not(feature = "paid-exit"))]
                let paid_probe_inactive = true;
                #[cfg(feature = "paid-exit")]
                if let Some(flow) = probe
                    .as_deref()
                    .filter(|f| f.matches_outbound(&packet.bytes))
                {
                    runs.push(flow.send_run(self, packet.bytes)?);
                    routed_packets += 1;
                    continue;
                }
                let destination = packet.destination;
                let debug_description = packet_debug.then(|| describe_ip_packet(&packet.bytes));
                let routed = match destination {
                    Some(destination) => cached_tun_destination_route(
                        &mesh,
                        &mut cached_destination_peer,
                        destination,
                        packet.bytes,
                    ),
                    None => packet_endpoints(packet.bytes.as_slice()).and_then(|(_, destination)| {
                        cached_tun_destination_route(
                            &mesh,
                            &mut cached_destination_peer,
                            destination,
                            packet.bytes,
                        )
                    }),
                };
                let Some(routed) = routed else {
                    if let Some(description) = debug_description {
                        eprintln!("fips: TUN packet had no FIPS route {description}");
                    }
                    continue;
                };
                routed_packets += 1;
                if packet_debug {
                    eprintln!(
                        "fips: TUN packet routed to {} {}",
                        routed.participant_pubkey,
                        describe_ip_packet(&routed.bytes)
                    );
                }
                let participant_pubkey = routed.participant_pubkey;
                let participant_key = routed.participant_pubkey_bytes;
                let endpoint_node_addr = routed.endpoint_node_addr;
                let fast_destination = if !packet_debug
                    && paid_probe_inactive
                    && destination.is_some()
                    && cached_destination_peer
                        .as_ref()
                        .is_some_and(|(cached_destination, peer)| {
                            Some(*cached_destination) == destination && !peer.via_default_route
                        }) {
                    destination
                } else {
                    None
                };
                #[cfg(feature = "paid-exit")]
                self.note_paid_route_outbound_packet(
                    Some(participant_pubkey),
                    participant_key.as_ref(),
                    &routed.bytes,
                )?;
                Self::push_endpoint_send_run(
                    runs,
                    &peer_identities,
                    participant_pubkey,
                    participant_key,
                    &endpoint_node_addr,
                    routed.bytes,
                );
                if let Some(destination) = fast_destination
                    && let Some(run) = runs.last_mut()
                    && run.matches_endpoint(
                        &endpoint_node_addr,
                        participant_key,
                        participant_pubkey,
                    )
                {
                    while let Some(next) = packets.peek() {
                        if next.destination != Some(destination) {
                            break;
                        }
                        let next = packets.next().expect("peeked packet");
                        input_packets = input_packets.saturating_add(1);
                        #[cfg(feature = "paid-exit")]
                        self.note_paid_route_outbound_packet(
                            Some(participant_pubkey),
                            participant_key.as_ref(),
                            &next.bytes,
                        )?;
                        routed_packets += 1;
                        let bytes_len = next.bytes.len();
                        run.payloads.push(next.bytes);
                        run.bytes_len = run.bytes_len.saturating_add(bytes_len);
                    }
                }
            }
        }
        drop(peer_identities);
        drop(mesh);

        let run_count = runs.len();
        crate::pipeline_profile::record_mesh_send_batch(
            input_packets,
            routed_packets,
            run_count,
            turn_capacity,
        );
        Ok(())
    }

    fn push_endpoint_send_run(
        runs: &mut Vec<FipsEndpointIdentitySendRun>,
        peer_identities: &FipsPeerIdentityMap,
        participant_pubkey: &str,
        participant_key: Option<ParticipantPubkeyBytes>,
        endpoint_node_addr: &[u8; 16],
        payload: FipsEndpointData,
    ) {
        if let Some(run) = runs.last_mut()
            && run.matches_endpoint(endpoint_node_addr, participant_key, participant_pubkey)
        {
            run.push_payload(payload);
            return;
        }

        if let Some(identity) = endpoint_identity_for_send(
            peer_identities,
            participant_key.as_ref(),
            endpoint_node_addr,
        ) {
            if let Some(run) = runs.last_mut()
                && run.matches(identity, participant_key, participant_pubkey)
            {
                run.push_payload(payload);
                return;
            }

            let run = FipsEndpointIdentitySendRun::new(
                participant_key
                    .is_none()
                    .then(|| participant_pubkey.to_string()),
                participant_key,
                identity,
                payload,
            );
            runs.push(run);
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "openbsd",
        target_os = "windows"
    ))]
    fn blocking_send_endpoint_send_runs<I>(&self, runs: I) -> Result<usize>
    where
        I: IntoIterator<Item = FipsEndpointIdentitySendRun>,
    {
        let mut sent = 0usize;
        for run in runs {
            let packet_count = run.payloads.len();
            self.endpoint
                .blocking_send_data_batch_to_peer(run.identity, run.payloads)
                .with_context(|| {
                    format!(
                        "failed to send {packet_count} private packets over FIPS endpoint data"
                    )
                })?;
            self.note_tx(
                run.participant_fallback.as_deref(),
                run.participant_key.as_ref(),
                run.bytes_len,
            )?;
            sent += packet_count;
        }

        Ok(sent)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "openbsd"))]
struct RoutedTunPipelinePacket<'a> {
    participant_pubkey: &'a str,
    participant_pubkey_bytes: Option<ParticipantPubkeyBytes>,
    endpoint_node_addr: [u8; 16],
    bytes: FipsEndpointData,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "openbsd"))]
fn cached_tun_destination_route<'a>(
    mesh: &'a FipsMeshRuntime,
    cached: &mut Option<(IpAddr, RoutedFipsPeer<'a>)>,
    destination: IpAddr,
    bytes: FipsEndpointData,
) -> Option<RoutedTunPipelinePacket<'a>> {
    let peer = if let Some((cached_destination, peer)) = cached.as_ref()
        && *cached_destination == destination
    {
        *peer
    } else {
        let peer = mesh.route_outbound_destination_peer(destination)?;
        *cached = Some((destination, peer));
        peer
    };
    if peer.via_default_route {
        mesh.note_cached_exit_outbound(*peer.endpoint_node_addr, &bytes);
    } else if let Some(key) = peer.participant_pubkey_bytes {
        mesh.note_cached_policy_outbound(key, &bytes);
    }

    Some(RoutedTunPipelinePacket {
        participant_pubkey: peer.participant_pubkey,
        participant_pubkey_bytes: peer.participant_pubkey_bytes.copied(),
        endpoint_node_addr: *peer.endpoint_node_addr,
        bytes,
    })
}
