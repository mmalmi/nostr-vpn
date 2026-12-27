//! A paid invoice is not money yet. It counts as added when the coins are in the wallet.
use super::flaky_mint::{balance, look_again, open, Fault, FlakyMint};
use super::*;

#[tokio::test]
async fn money_is_added_when_the_coins_are_here() {
    // The mint got the request and its answer went missing, or it never heard of it.
    for fault in [Fault::LastWork, Fault::Unreachable] {
        let root = tempfile::tempdir().unwrap();
        let mint = FlakyMint::start(root.path(), "flaky").await;
        let service = open(&root.path().join("wallet")).await;
        let quote = service.create_topup_quote(&mint.url, 8).await.unwrap();
        let shown = || async {
            let entries = service.load_wallet_activity().await.unwrap();
            assert_eq!(entries.len(), 1);
            (entries[0].status.clone(), balance(&service, &mint).await)
        };
        assert_eq!(shown().await, (CashuWalletActivityStatus::Pending, 0));
        mint.pay(&quote.payment_request);
        mint.plan("/v1/mint/bolt11", fault, 1);
        look_again(&service).await;
        service.load_wallet_overview(true).await.unwrap();
        assert_eq!(shown().await, (CashuWalletActivityStatus::Pending, 0));
        mint.works_again();
        look_again(&service).await;
        service.load_wallet_overview(true).await.unwrap();
        assert_eq!(shown().await, (CashuWalletActivityStatus::Complete, 8));
    }
}
