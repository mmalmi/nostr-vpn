//! A payment that needed change first is as open as any other until somebody takes it.
use super::flaky_mint::{balance, look_again, one_coin, open, FlakyMint};
use super::*;

#[tokio::test]
async fn a_payment_that_needed_change_stays_open_until_somebody_takes_it() {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "flaky").await;
    let payer = open(&root.path().join("payer")).await;
    let payee = open(&root.path().join("payee")).await;
    mint.fund(&payer, 64).await;
    one_coin(&payer, &mint).await;
    let first = payer.send_payment_token(&mint.url, 21).await.unwrap();
    let second = payer.send_payment_token(&mint.url, 3).await.unwrap();
    let statuses = || async {
        look_again(&payer).await;
        payer.recover_startup_state().await;
        let entries = payer.load_wallet_activity().await.unwrap();
        [&first, &second].map(|sent| {
            let sent = Some(sent.operation_id.as_str());
            let mut entries = entries.iter();
            let entry = entries.find(|entry| entry.operation_id.as_deref() == sent);
            entry.unwrap().status.clone()
        })
    };
    use CashuWalletActivityStatus::{Complete, Pending, Reclaimed};
    assert_eq!(statuses().await, [Pending, Pending]);
    let back = payer.revoke_pending_payment(&mint.url, &first.operation_id);
    assert_eq!(back.await.unwrap(), 21);
    assert_eq!(balance(&payer, &mint).await, 61);
    assert!(payee.receive_payment_token(&first.token).await.is_err());
    payee.receive_payment_token(&second.token).await.unwrap();
    assert_eq!(statuses().await, [Reclaimed, Complete]);
    assert_eq!(balance(&payer, &mint).await, 61);
}
