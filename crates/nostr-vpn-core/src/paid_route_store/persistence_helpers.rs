pub(super) fn normalize_optional_country_code(value: Option<String>) -> Option<String> {
    normalize_optional_probe_string(value).map(|value| value.to_ascii_uppercase())
}

pub(super) fn ensure_seller_channel_matches(
    channel: &PaidRouteChannelRecord,
    service_id: &str,
    buyer_npub: &str,
) -> Result<()> {
    if channel.role != PaidRouteChannelRole::Seller {
        return Err(anyhow!(
            "paid route channel {} is not a seller channel",
            channel.channel_id
        ));
    }
    if channel.offer_id != service_id {
        return Err(anyhow!(
            "paid route channel {} belongs to service {}, not {}",
            channel.channel_id,
            channel.offer_id,
            service_id
        ));
    }
    if normalize_paid_route_npub(&channel.counterparty_npub, "buyer")? != buyer_npub {
        return Err(anyhow!(
            "paid route payment buyer does not match channel counterparty"
        ));
    }
    Ok(())
}

pub(super) fn apply_delivered_bytes(usage: &mut PaidRouteUsage, delivered_bytes: u64) {
    usage.billable_bytes = usage.billable_bytes.max(delivered_bytes);
}

pub(super) fn paid_route_amount_due_for_delivered_units(
    config: &PaidExitConfig,
    usage: &PaidRouteUsage,
    delivered_units: u64,
) -> u64 {
    let mut usage = usage.clone();
    apply_delivered_bytes(&mut usage, delivered_units);
    config.amount_due_msat(&usage)
}

pub(super) fn apply_usage_delta(usage: &mut PaidRouteUsage, delta: &PaidRouteUsage) {
    usage.add_assign(delta);
}

pub(super) fn paid_route_buyer_session_id_suffix(
    offer_key: &str,
    offer_id: &str,
    mint_url: &str,
    now_unix: u64,
) -> String {
    let mut hasher = DefaultHasher::new();
    offer_key.hash(&mut hasher);
    offer_id.hash(&mut hasher);
    mint_url.hash(&mut hasher);
    now_unix.hash(&mut hasher);
    let readable = sanitize_id_component(offer_id);
    format!("{readable}-{now_unix}-{:016x}", hasher.finish())
}

pub(super) fn sanitize_id_component(value: &str) -> String {
    let mut out = value
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "route".to_string()
    } else if out.len() > 48 {
        out.chars().take(48).collect()
    } else {
        out
    }
}

pub(super) fn normalize_mint_list(values: &[String]) -> Vec<String> {
    let mut values = values
        .iter()
        .flat_map(|value| value.split([',', '\n', '\r', '\t']))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
}

pub(super) fn normalize_paid_route_npub(value: &str, role: &str) -> Result<String> {
    let public_key = PublicKey::parse(value.trim())
        .map_err(|error| anyhow!("invalid paid route {role} npub: {error}"))?;
    public_key
        .to_bech32()
        .context("failed to encode paid route npub")
}
