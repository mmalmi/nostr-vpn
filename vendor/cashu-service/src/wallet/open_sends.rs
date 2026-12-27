//! CDK asks the mint about the coins that belong to a send, to see whether somebody took it. When the send needed
//! change first, those are the coins it swapped, which are used of course, and an open payment would count as taken.
use super::*;
use cdk::wallet::types::{OperationData, SendSagaState, WalletSagaState};

/// Ties each open send to the coins in its token.
pub(super) async fn tie_to_their_tokens(wallet: &cdk::Wallet) -> Result<()> {
    let store = &wallet.localstore;
    for saga in store.get_incomplete_sagas().await? {
        let (
            WalletSagaState::Send(SendSagaState::TokenCreated | SendSagaState::RollingBack),
            OperationData::Send(send),
        ) = (&saga.state, &saga.data)
        else {
            continue;
        };
        if saga.mint_url != wallet.mint_url || saga.unit != wallet.unit {
            continue;
        }
        let Some(token) = &send.proofs else {
            continue;
        };
        let ys = token.iter().map(Proof::y).collect::<Result<Vec<_>, _>>()?;
        let mut coins = store.get_reserved_proofs(&saga.id).await?;
        coins.retain(|coin| !ys.contains(&coin.y));
        coins
            .iter_mut()
            .for_each(|coin| coin.used_by_operation = None);
        let mut sent = store.get_proofs_by_ys(ys).await?;
        sent.retain(|coin| coin.used_by_operation != Some(saga.id));
        for coin in &mut sent {
            coin.used_by_operation = Some(saga.id);
        }
        coins.append(&mut sent);
        if !coins.is_empty() {
            store.update_proofs(coins, vec![]).await?;
        }
    }
    Ok(())
}
