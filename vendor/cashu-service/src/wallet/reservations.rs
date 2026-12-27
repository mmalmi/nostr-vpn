use super::*;

// Coins that were found while another copy of the wallet used them have no owner here either.
// Run under the service's operation lock after durable saga recovery. Exported
// tokens use PendingSpent, and active operations retain used_by_operation.
pub(super) async fn recover_orphaned_reservations(wallet: &cdk::Wallet) -> Result<u64> {
    let mut proofs = wallet
        .localstore
        .get_proofs(
            Some(wallet.mint_url.clone()),
            Some(wallet.unit.clone()),
            Some(vec![State::Reserved, State::Pending]),
            None,
        )
        .await?
        .into_iter()
        .filter(|proof| proof.used_by_operation.is_none() && !is_legacy_refund(&proof.proof))
        .collect::<Vec<_>>();
    if proofs.is_empty() {
        return Ok(0);
    }

    let ys: Vec<_> = proofs.iter().map(|proof| proof.y).collect();
    let by_y = super::seed_coins::mint_states(wallet, &ys)
        .await
        .context("Failed to check abandoned Cashu reservations with the mint")?;

    let mut recovered = 0_u64;
    proofs.retain_mut(|proof| match by_y[&proof.y] {
        State::Unspent => {
            recovered = recovered.saturating_add(proof.proof.amount.to_u64());
            proof.state = State::Unspent;
            true
        }
        State::Spent => {
            // Retain the proof record for audit, but never return it to balance.
            proof.state = State::Spent;
            true
        }
        _ => false,
    });
    if !proofs.is_empty() {
        wallet
            .localstore
            .update_proofs(proofs, vec![])
            .await
            .context("Failed to persist recovered Cashu reservations")?;
    }
    Ok(recovered)
}
