impl AppConfig {
    /// Sign the active or specified network's roster using the single canonical
    /// `NetworkRoster` builder so no signing site can omit v2 fields.
    pub fn sign_network_roster(
        &self,
        network_entry_id: &str,
        fallback_signed_at: u64,
    ) -> Result<SignedRoster> {
        let shared = self.shared_network_roster(network_entry_id)?;
        let roster = crate::fips_control::network_roster_from_shared_roster(
            &shared,
            fallback_signed_at,
        );
        SignedRoster::sign(&shared.network_id, roster, &self.nostr_keys()?)
    }

    pub fn effective_mesh_tunnel_ipv4s_for_network(
        &self,
        network_entry_id: &str,
    ) -> BTreeMap<String, Ipv4Addr> {
        let Some(network) = self.network_by_id(network_entry_id) else {
            return BTreeMap::new();
        };
        let mesh_id = normalize_runtime_network_id(&network.network_id);
        let mut members = network.devices.clone();
        if let Ok(own_pubkey) = self.own_nostr_pubkey_hex() {
            members.push(own_pubkey);
        }
        members.sort();
        members.dedup();
        if let Ok(map) = effective_mesh_tunnel_ipv4s(&mesh_id, &members, &network.tunnel_addresses)
        {
            return map;
        }
        let mut fallback = BTreeMap::new();
        for member in &members {
            if let Some(ip) = network.tunnel_addresses.get(member).copied().or_else(|| {
                derive_mesh_tunnel_ip(&mesh_id, member)
                    .and_then(|cidr| cidr.strip_suffix("/32")?.parse().ok())
            }) {
                fallback.insert(member.clone(), ip);
            }
        }
        fallback
    }

    pub fn effective_tunnel_ipv4_for_member(
        &self,
        mesh_network_id: &str,
        member_pubkey: &str,
    ) -> Option<Ipv4Addr> {
        let normalized_member = normalize_nostr_pubkey(member_pubkey).ok()?;
        let normalized_mesh = normalize_runtime_network_id(mesh_network_id);
        if let Some(network) = self
            .networks
            .iter()
            .find(|network| normalize_runtime_network_id(&network.network_id) == normalized_mesh)
            && let Some(assigned) = network.tunnel_addresses.get(&normalized_member).copied()
            && is_assignable_tunnel_ipv4(assigned)
        {
            return Some(assigned);
        }
        derive_mesh_tunnel_ip(&normalized_mesh, &normalized_member)?
            .strip_suffix("/32")?
            .parse()
            .ok()
    }

    pub fn effective_tunnel_cidr_for_member(
        &self,
        mesh_network_id: &str,
        member_pubkey: &str,
    ) -> Option<String> {
        self.effective_tunnel_ipv4_for_member(mesh_network_id, member_pubkey)
            .map(|ip| format!("{ip}/32"))
    }

    pub fn set_network_member_tunnel_address(
        &mut self,
        network_entry_id: &str,
        member: &str,
        address: Option<Ipv4Addr>,
    ) -> Result<()> {
        let member_hex = normalize_nostr_pubkey(member)?;
        let own_pubkey = self.own_nostr_pubkey_hex()?;
        let members = {
            let network = self
                .network_by_id(network_entry_id)
                .ok_or_else(|| anyhow!("network not found"))?;
            if !network.admins.iter().any(|admin| admin == &own_pubkey) {
                return Err(anyhow!("only a network admin can assign tunnel addresses"));
            }
            let mut members = network.devices.clone();
            members.push(own_pubkey.clone());
            members.sort();
            members.dedup();
            members
        };
        let mesh_id = self
            .network_by_id(network_entry_id)
            .map(|network| normalize_runtime_network_id(&network.network_id))
            .unwrap_or_default();
        let mut candidate = self
            .network_by_id(network_entry_id)
            .map(|network| network.tunnel_addresses.clone())
            .unwrap_or_default();
        match address {
            Some(ip) => {
                candidate.insert(member_hex, ip);
            }
            None => {
                candidate.remove(&member_hex);
            }
        }
        let effective = effective_mesh_tunnel_ipv4s(&mesh_id, &members, &candidate)?;
        // Reject if any approved subnet route on another member would overlap the new IP.
        if let Some(network) = self.network_by_id(network_entry_id) {
            for (router, routes) in &network.approved_routes {
                for cidr in routes {
                    if let Some((net, bits)) = parse_ipv4_cidr(cidr) {
                        for (other_member, &other_ip) in &effective {
                            if other_member != router && ipv4_cidr_contains(net, bits, other_ip) {
                                return Err(anyhow!(
                                    "tunnel address {other_ip} conflicts with approved subnet route {cidr}"
                                ));
                            }
                        }
                    }
                }
            }
        }
        let network = self
            .network_by_id_mut(network_entry_id)
            .ok_or_else(|| anyhow!("network not found"))?;
        network.tunnel_addresses = candidate;
        network.min_roster_version = network.min_roster_version.max(2);
        self.note_network_roster_local_change(network_entry_id)?;
        Ok(())
    }

    pub fn set_network_dns(
        &mut self,
        network_entry_id: &str,
        dns_nodes: Vec<String>,
        dns_override: bool,
    ) -> Result<()> {
        let own_pubkey = self.own_nostr_pubkey_hex()?;
        let members = {
            let network = self
                .network_by_id(network_entry_id)
                .ok_or_else(|| anyhow!("network not found"))?;
            if !network.admins.iter().any(|admin| admin == &own_pubkey) {
                return Err(anyhow!("only a network admin can configure network DNS"));
            }
            let mut members = network.devices.clone();
            members.push(own_pubkey.clone());
            members.sort();
            members.dedup();
            members
        };
        let mut normalized_nodes = Vec::new();
        for node in dns_nodes {
            let trimmed = node.trim();
            if trimmed.is_empty() {
                continue;
            }
            let hex = normalize_nostr_pubkey(trimmed)?;
            if !members.contains(&hex) {
                return Err(anyhow!("DNS node '{hex}' is not a member of this network"));
            }
            if !normalized_nodes.contains(&hex) {
                normalized_nodes.push(hex);
            }
        }
        let network = self
            .network_by_id_mut(network_entry_id)
            .ok_or_else(|| anyhow!("network not found"))?;
        network.dns_nodes = normalized_nodes;
        network.dns_override = dns_override;
        network.min_roster_version = network.min_roster_version.max(2);
        self.note_network_roster_local_change(network_entry_id)?;
        Ok(())
    }

    pub fn set_network_split_dns(
        &mut self,
        network_entry_id: &str,
        domain: &str,
        targets: Vec<String>,
    ) -> Result<()> {
        let own_pubkey = self.own_nostr_pubkey_hex()?;
        let normalized_domain = normalize_split_dns_domain(domain)
            .ok_or_else(|| anyhow!("invalid split DNS domain '{domain}'"))?;
        let members = {
            let network = self
                .network_by_id(network_entry_id)
                .ok_or_else(|| anyhow!("network not found"))?;
            if !network.admins.iter().any(|admin| admin == &own_pubkey) {
                return Err(anyhow!("only a network admin can configure split DNS"));
            }
            let mut members = network.devices.clone();
            members.push(own_pubkey.clone());
            members.sort();
            members.dedup();
            members
        };
        let magic_dns_ip: Ipv4Addr = crate::MESH_MAGIC_DNS_SERVER
            .parse()
            .expect("MESH_MAGIC_DNS_SERVER is valid IPv4");
        let mut normalized_targets = Vec::new();
        for raw_target in targets {
            let trimmed = raw_target.trim();
            if trimmed.is_empty() {
                continue;
            }
            let target = if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip == magic_dns_ip
                {
                    return Err(anyhow!("split DNS target IP {ip} is not usable"));
                }
                ip.to_string()
            } else {
                let hex = normalize_nostr_pubkey(trimmed)?;
                if !members.contains(&hex) {
                    return Err(anyhow!(
                        "split DNS target member '{hex}' is not a member of this network"
                    ));
                }
                hex
            };
            if !normalized_targets.contains(&target) {
                normalized_targets.push(target);
            }
        }
        let network = self
            .network_by_id_mut(network_entry_id)
            .ok_or_else(|| anyhow!("network not found"))?;
        if normalized_targets.is_empty() {
            network.split_dns.remove(&normalized_domain);
        } else {
            network
                .split_dns
                .insert(normalized_domain, normalized_targets);
        }
        network.min_roster_version = network.min_roster_version.max(2);
        self.note_network_roster_local_change(network_entry_id)?;
        Ok(())
    }

    pub fn network_dns_route(&self) -> NetworkDnsRoute {
        if !self.active_network_has_confirmed_local_identity() {
            return NetworkDnsRoute::Off;
        }
        let Some(network) = self.active_network_opt() else {
            return NetworkDnsRoute::Off;
        };
        let own_pubkey = self.own_nostr_pubkey_hex().ok();
        if let Some(own) = own_pubkey.as_deref()
            && network.dns_nodes.iter().any(|node| node == own)
        {
            return NetworkDnsRoute::ServesNetwork;
        }
        if !network.dns_override {
            return NetworkDnsRoute::Off;
        }
        let mesh_id = normalize_runtime_network_id(&network.network_id);
        let servers = network
            .dns_nodes
            .iter()
            .filter(|node| own_pubkey.as_deref() != Some(node.as_str()))
            .filter(|node| network.devices.iter().any(|device| device == *node))
            .filter_map(|node| self.effective_tunnel_ipv4_for_member(&mesh_id, node))
            .collect::<Vec<_>>();
        if servers.is_empty() {
            NetworkDnsRoute::Unavailable
        } else {
            NetworkDnsRoute::Nameservers(servers)
        }
    }

    pub fn effective_split_dns_servers(&self) -> BTreeMap<String, Vec<Ipv4Addr>> {
        if !self.active_network_has_confirmed_local_identity() {
            return BTreeMap::new();
        }
        let Some(network) = self.active_network_opt() else {
            return BTreeMap::new();
        };
        let own_pubkey = self.own_nostr_pubkey_hex().ok();
        let mesh_id = normalize_runtime_network_id(&network.network_id);
        let mut resolved = BTreeMap::new();
        for (domain, targets) in &network.split_dns {
            let mut ips = Vec::new();
            for target in targets {
                if let Ok(ip) = target.parse::<Ipv4Addr>() {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                    continue;
                }
                let Ok(member_hex) = normalize_nostr_pubkey(target) else {
                    continue;
                };
                if own_pubkey.as_deref() == Some(member_hex.as_str()) {
                    continue;
                }
                if !network.devices.iter().any(|device| device == &member_hex) {
                    continue;
                }
                if let Some(ip) = self.effective_tunnel_ipv4_for_member(&mesh_id, &member_hex)
                    && !ips.contains(&ip)
                {
                    ips.push(ip);
                }
            }
            if !ips.is_empty() {
                resolved.insert(domain.clone(), ips);
            }
        }
        resolved
    }

    pub fn set_network_approved_route(
        &mut self,
        network_entry_id: &str,
        member: &str,
        cidr: &str,
        approved: bool,
    ) -> Result<()> {
        let member_hex = normalize_nostr_pubkey(member)?;
        let normalized_cidr = normalize_approved_subnet_route_ipv4(cidr)?;
        let own_pubkey = self.own_nostr_pubkey_hex()?;
        let (members, effective_ips) = {
            let network = self
                .network_by_id(network_entry_id)
                .ok_or_else(|| anyhow!("network not found"))?;
            if !network.admins.iter().any(|admin| admin == &own_pubkey) {
                return Err(anyhow!("only a network admin can approve subnet routes"));
            }
            let mut members = network.devices.clone();
            members.push(own_pubkey.clone());
            members.sort();
            members.dedup();
            if !members.contains(&member_hex) {
                return Err(anyhow!("route member '{member_hex}' is not in this network"));
            }
            let effective = self.effective_mesh_tunnel_ipv4s_for_network(network_entry_id);
            (members, effective)
        };
        let _ = members;
        if approved {
            let (net, bits) = parse_ipv4_cidr(&normalized_cidr).expect("validated CIDR");
            for (other_member, &other_ip) in &effective_ips {
                if other_member != &member_hex && ipv4_cidr_contains(net, bits, other_ip) {
                    return Err(anyhow!(
                        "subnet route {normalized_cidr} overlaps member {other_member}'s tunnel IP {other_ip}"
                    ));
                }
            }
        }
        let network = self
            .network_by_id_mut(network_entry_id)
            .ok_or_else(|| anyhow!("network not found"))?;
        if approved {
            for (owner, routes) in &network.approved_routes {
                if owner != &member_hex && routes.iter().any(|route| route == &normalized_cidr) {
                    return Err(anyhow!(
                        "subnet route {normalized_cidr} is already approved for {owner}"
                    ));
                }
            }
            let routes = network.approved_routes.entry(member_hex).or_default();
            if !routes.iter().any(|route| route == &normalized_cidr) {
                routes.push(normalized_cidr);
                routes.sort();
            }
        } else if let Some(routes) = network.approved_routes.get_mut(&member_hex) {
            routes.retain(|route| route != &normalized_cidr);
            if routes.is_empty() {
                network.approved_routes.remove(&member_hex);
            }
        }
        network.min_roster_version = network.min_roster_version.max(2);
        self.note_network_roster_local_change(network_entry_id)?;
        Ok(())
    }

    pub fn active_network_approved_routes(&self) -> BTreeMap<String, Vec<String>> {
        if !self.active_network_has_confirmed_local_identity() {
            return BTreeMap::new();
        }
        self.active_network_opt()
            .map(|network| network.approved_routes.clone())
            .unwrap_or_default()
    }

    pub fn set_network_policy(
        &mut self,
        network_entry_id: &str,
        policy: Option<NetworkPolicy>,
    ) -> Result<()> {
        let own_pubkey = self.own_nostr_pubkey_hex()?;
        let members = {
            let network = self
                .network_by_id(network_entry_id)
                .ok_or_else(|| anyhow!("network not found"))?;
            if !network.admins.iter().any(|admin| admin == &own_pubkey) {
                return Err(anyhow!("only a network admin can edit access policy"));
            }
            let mut members = network.devices.clone();
            members.push(own_pubkey.clone());
            members.sort();
            members.dedup();
            members
        };
        let validated = match policy {
            Some(policy) => Some(policy.normalize_and_validate(&members)?),
            None => None,
        };
        let network = self
            .network_by_id_mut(network_entry_id)
            .ok_or_else(|| anyhow!("network not found"))?;
        network.policy = validated;
        network.min_roster_version = network.min_roster_version.max(2);
        self.note_network_roster_local_change(network_entry_id)?;
        Ok(())
    }

    pub fn add_member_to_network_policy_groups(
        &mut self,
        network_entry_id: &str,
        member: &str,
        groups: &[String],
    ) -> Result<Vec<String>> {
        if groups.is_empty() {
            return Ok(Vec::new());
        }
        let own_pubkey = self.own_nostr_pubkey_hex()?;
        let member_hex = normalize_nostr_pubkey(member)?;
        let mut policy = {
            let network = self
                .network_by_id(network_entry_id)
                .ok_or_else(|| anyhow!("network not found"))?;
            if !network.admins.iter().any(|admin| admin == &own_pubkey) {
                return Err(anyhow!("only a network admin can edit access policy"));
            }
            network.policy.clone().ok_or_else(|| {
                anyhow!(
                    "cannot assign policy group because this network has no access policy; configure one first with `nvpn policy set`"
                )
            })?
        };
        let mut assigned = Vec::with_capacity(groups.len());
        for raw_group in groups {
            let trimmed = raw_group.trim();
            let group_name = crate::network_policy::validate_policy_group_name(
                trimmed.strip_prefix("group:").unwrap_or(trimmed),
            )?;
            let entry = policy.groups.entry(group_name.clone()).or_default();
            if !entry.iter().any(|existing| {
                normalize_nostr_pubkey(existing).ok().as_deref() == Some(member_hex.as_str())
            }) {
                entry.push(member_hex.clone());
            }
            assigned.push(group_name);
        }
        assigned.sort();
        assigned.dedup();
        self.set_network_policy(network_entry_id, Some(policy))?;
        Ok(assigned)
    }

    pub fn active_network_policy(&self) -> Option<&NetworkPolicy> {
        if !self.active_network_has_confirmed_local_identity() {
            return None;
        }
        self.active_network_opt()?.policy.as_ref()
    }
}

fn normalize_network_v2_fields(network: &mut NetworkConfig, own_pubkey: Option<&str>) {
    let mut members = network.devices.clone();
    if let Some(own) = own_pubkey {
        members.push(own.to_string());
    }
    members.sort();
    members.dedup();

    let mut normalized_addresses = BTreeMap::new();
    for (member, &address) in &network.tunnel_addresses {
        if let Ok(hex) = normalize_nostr_pubkey(member)
            && is_assignable_tunnel_ipv4(address)
        {
            normalized_addresses.insert(hex, address);
        }
    }
    network.tunnel_addresses = normalized_addresses;

    let mut normalized_dns = Vec::new();
    for node in &network.dns_nodes {
        if let Ok(hex) = normalize_nostr_pubkey(node)
            && !normalized_dns.contains(&hex)
        {
            normalized_dns.push(hex);
        }
    }
    network.dns_nodes = normalized_dns;

    let mut normalized_split = BTreeMap::new();
    for (domain, targets) in &network.split_dns {
        let Some(domain) = normalize_split_dns_domain(domain) else {
            continue;
        };
        let mut out_targets = Vec::new();
        for target in targets {
            let trimmed = target.trim();
            let normalized = if trimmed.parse::<Ipv4Addr>().is_ok() {
                trimmed.to_string()
            } else if let Ok(hex) = normalize_nostr_pubkey(trimmed) {
                hex
            } else {
                continue;
            };
            if !out_targets.contains(&normalized) {
                out_targets.push(normalized);
            }
        }
        if !out_targets.is_empty() {
            normalized_split.insert(domain, out_targets);
        }
    }
    network.split_dns = normalized_split;

    let mut normalized_routes = BTreeMap::new();
    for (member, routes) in &network.approved_routes {
        let Ok(hex) = normalize_nostr_pubkey(member) else {
            continue;
        };
        let mut out_routes = routes
            .iter()
            .filter_map(|cidr| normalize_approved_subnet_route_ipv4(cidr).ok())
            .collect::<Vec<_>>();
        out_routes.sort();
        out_routes.dedup();
        if !out_routes.is_empty() {
            normalized_routes.insert(hex, out_routes);
        }
    }
    network.approved_routes = normalized_routes;

    if let Some(policy) = network.policy.as_mut() {
        let mut groups = BTreeMap::new();
        for (name, group_members) in &policy.groups {
            let mut normalized_members = group_members
                .iter()
                .filter_map(|member| normalize_nostr_pubkey(member).ok())
                .collect::<Vec<_>>();
            normalized_members.sort();
            normalized_members.dedup();
            if !normalized_members.is_empty() {
                groups.insert(name.clone(), normalized_members);
            }
        }
        policy.groups = groups;
        for grant in &mut policy.grants {
            if grant.src != "*" && !grant.src.starts_with("group:")
                && let Ok(hex) = normalize_nostr_pubkey(&grant.src)
            {
                grant.src = hex;
            }
            if grant.dst != "*"
                && !grant.dst.eq_ignore_ascii_case("internet")
                && !grant.dst.starts_with("group:")
                && !grant.dst.contains('/')
                && let Ok(hex) = normalize_nostr_pubkey(&grant.dst)
            {
                grant.dst = hex;
            }
        }
    }

    if network.min_roster_version < 1 {
        network.min_roster_version = 1;
    }
    if !network.tunnel_addresses.is_empty()
        || !network.dns_nodes.is_empty()
        || network.dns_override
        || !network.split_dns.is_empty()
        || !network.approved_routes.is_empty()
        || network.policy.is_some()
    {
        network.min_roster_version = network.min_roster_version.max(2);
    }
}

fn canonicalize_network_v2_fields(network: &mut NetworkConfig) {
    network.tunnel_addresses = network
        .tunnel_addresses
        .iter()
        .filter_map(|(member, &address)| Some((canonical_npub_key(member)?, address)))
        .collect();
    network.dns_nodes = network
        .dns_nodes
        .iter()
        .filter_map(|node| canonical_npub_key(node))
        .collect();
    for targets in network.split_dns.values_mut() {
        *targets = targets
            .iter()
            .map(|target| {
                if target.parse::<Ipv4Addr>().is_ok() {
                    target.clone()
                } else {
                    canonical_npub_key(target).unwrap_or_else(|| target.clone())
                }
            })
            .collect();
    }
    network.approved_routes = network
        .approved_routes
        .iter()
        .filter_map(|(member, routes)| Some((canonical_npub_key(member)?, routes.clone())))
        .collect();
    if let Some(policy) = &network.policy {
        network.policy = Some(policy.canonicalize_pubkeys_to_npub());
    }
}

fn prune_network_v2_fields_to_members(network: &mut NetworkConfig, members: &[String]) {
    let member_set = members.iter().cloned().collect::<HashSet<_>>();
    network
        .tunnel_addresses
        .retain(|member, _| member_set.contains(member));
    network.dns_nodes.retain(|node| member_set.contains(node));
    network.split_dns.retain(|_, targets| {
        targets.retain(|target| {
            target.parse::<Ipv4Addr>().is_ok() || member_set.contains(target)
        });
        !targets.is_empty()
    });
    network
        .approved_routes
        .retain(|member, routes| member_set.contains(member) && !routes.is_empty());
    if let Some(policy) = network.policy.as_mut() {
        policy.groups.retain(|_, group_members| {
            group_members.retain(|member| member_set.contains(member));
            !group_members.is_empty()
        });
        let valid_groups = policy.groups.keys().cloned().collect::<HashSet<_>>();
        policy.grants.retain(|grant| {
            let src_ok = grant.src == "*"
                || grant
                    .src
                    .strip_prefix("group:")
                    .is_some_and(|group| valid_groups.contains(group))
                || member_set.contains(&grant.src);
            let dst_ok = grant.dst == "*"
                || grant.dst == "internet"
                || grant.dst.contains('/')
                || grant
                    .dst
                    .strip_prefix("group:")
                    .is_some_and(|group| valid_groups.contains(group))
                || member_set.contains(&grant.dst);
            src_ok && dst_ok
        });
    }
}
