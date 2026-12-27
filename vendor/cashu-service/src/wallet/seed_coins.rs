//! Coins are made from the wallet's seed and a number for each keyset, and a mint tells which of them it has signed.
use super::*;
use cdk::dhke::construct_proofs;
use cdk::nuts::{
    BlindedMessage, CheckStateRequest, Id, PreMintSecrets, PublicKey, RestoreRequest,
    RestoreResponse,
};
use std::collections::HashSet;

/// What the mint says about each of these coins. An answer that leaves one out or adds another is refused, and the
/// saved coins stay as they are.
pub(super) async fn mint_states(
    wallet: &cdk::Wallet,
    ys: &[PublicKey],
) -> Result<HashMap<PublicKey, State>> {
    let mut states = HashMap::new();
    for ys in ys.chunks(256) {
        let request = CheckStateRequest { ys: ys.to_vec() };
        let answer = wallet.mint_connector().post_check_state(request).await?;
        let asked: HashSet<_> = ys.iter().collect();
        for state in answer.states {
            anyhow::ensure!(
                asked.contains(&state.y),
                "Mint returned an unrelated proof state"
            );
            anyhow::ensure!(
                matches!(state.state, State::Unspent | State::Pending | State::Spent),
                "Mint returned an invalid proof state"
            );
            anyhow::ensure!(
                states.insert(state.y, state.state).is_none(),
                "Mint returned duplicate proof states"
            );
        }
    }
    let complete = ys.iter().all(|y| states.contains_key(y));
    anyhow::ensure!(complete, "Mint omitted requested proof states");
    Ok(states)
}

/// Which of these outputs the mint has signed at some time.
pub(super) async fn signatures(
    wallet: &cdk::Wallet,
    outputs: Vec<BlindedMessage>,
) -> Result<RestoreResponse, cdk::Error> {
    let connector = wallet.mint_connector();
    connector.post_restore(RestoreRequest { outputs }).await
}

/// The signed coins among the ones with these numbers, whether they are used or not.
pub(super) async fn coins(
    wallet: &cdk::Wallet,
    asked: &PreMintSecrets,
    answer: RestoreResponse,
) -> Result<Vec<ProofInfo>> {
    anyhow::ensure!(
        answer.outputs.len() == answer.signatures.len(),
        "The mint gave an incomplete answer"
    );
    let mut signatures: HashMap<_, _> = (answer.outputs.iter())
        .map(|output| output.blinded_secret)
        .zip(answer.signatures)
        .collect();
    let (mut signed, mut rs, mut secrets, mut numbers) = (vec![], vec![], vec![], vec![]);
    for made in asked.iter() {
        // Outputs that are locked to somebody are not made from the seed.
        let Some(signature) = signatures.remove(&made.blinded_message.blinded_secret) else {
            continue;
        };
        anyhow::ensure!(
            signature.keyset_id == made.blinded_message.keyset_id,
            "The mint answered with another keyset"
        );
        numbers.push(made.derivation_index.context("Invalid wallet counter")?);
        signed.push(signature);
        rs.push(made.r.clone());
        secrets.push(made.secret.clone());
    }
    if signed.is_empty() {
        return Ok(Vec::new());
    }
    let keys = wallet.keyset(asked.keyset_id).await?.keys;
    let proofs = construct_proofs(signed, rs, secrets, &keys)?;
    (proofs.into_iter().zip(numbers))
        .map(|(proof, number)| {
            if proof.dleq.is_some() {
                let key = keys.amount_key(proof.amount);
                proof.verify_dleq(key.context("The mint has no such coin")?)?;
            }
            let (mint, unit) = (wallet.mint_url.clone(), wallet.unit.clone());
            let coin = ProofInfo::new(proof, mint, State::Unspent, unit)?;
            Ok(coin.with_derivation_index(number))
        })
        .collect()
}

pub(super) fn made_from_seed(
    service: &CashuWalletService,
    keyset: Id,
    numbers: std::ops::Range<u32>,
) -> Result<PreMintSecrets> {
    let seed = service.repository().seed();
    let made = PreMintSecrets::restore_batch(keyset, seed, numbers.start, numbers.end)?;
    Ok(made)
}

/// The coins that are new here, and what the mint says about them. Coins that this wallet knows keep their state:
/// they can be set aside for a payment.
pub(super) async fn new_here(
    wallet: &cdk::Wallet,
    mut coins: Vec<ProofInfo>,
) -> Result<Vec<ProofInfo>> {
    if coins.is_empty() {
        return Ok(coins);
    }
    let ys: Vec<_> = coins.iter().map(|coin| coin.y).collect();
    let known = wallet.localstore.get_proofs_by_ys(ys).await?;
    let known: HashSet<_> = known.into_iter().map(|coin| coin.y).collect();
    coins.retain(|coin| !known.contains(&coin.y));
    let ys: Vec<_> = coins.iter().map(|coin| coin.y).collect();
    let states = mint_states(wallet, &ys).await?;
    for coin in &mut coins {
        coin.state = states[&coin.y];
    }
    Ok(coins)
}

/// Adds the coins that are new here and not used yet.
pub(super) async fn keep_unused(wallet: &cdk::Wallet, coins: Vec<ProofInfo>) -> Result<u64> {
    let mut new = new_here(wallet, coins).await?;
    new.retain(|coin| coin.state != State::Spent);
    let unspent = new.iter().filter(|coin| coin.state == State::Unspent);
    let added = unspent.map(|coin| coin.proof.amount.to_u64()).sum();
    wallet.localstore.update_proofs(new, vec![]).await?;
    Ok(added)
}
