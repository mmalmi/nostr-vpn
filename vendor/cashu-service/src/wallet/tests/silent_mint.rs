//! A mint that takes a request and never says anything must not keep the others waiting.
use super::flaky_mint::{balance, look_again, open, Fault, FlakyMint};
use super::*;
use std::time::Duration;

async fn impatient(path: &std::path::Path) -> CashuWalletService {
    let wallet = open(path).await;
    // Enough for a busy test machine.
    wallet.patience.set(Duration::from_secs(4));
    wallet
}
async fn soon<T>(work: impl std::future::Future<Output = T>) -> T {
    let limit = Duration::from_secs(25);
    tokio::time::timeout(limit, work)
        .await
        .expect("still waiting")
}

#[tokio::test]
async fn a_silent_mint_is_reported_and_the_others_are_checked() {
    let root = tempfile::tempdir().unwrap();
    let mints = [
        FlakyMint::start(root.path(), "one").await,
        FlakyMint::start(root.path(), "two").await,
    ];
    let wallet = impatient(&root.path().join("wallet")).await;
    for (silent, works) in [(&mints[0], &mints[1]), (&mints[1], &mints[0])] {
        let mut invoices = Vec::new();
        for mint in &mints {
            invoices.push(wallet.create_topup_quote(&mint.url, 8).await.unwrap());
        }
        let before = balance(&wallet, works).await;
        for (mint, invoice) in mints.iter().zip(&invoices) {
            mint.pay(&invoice.payment_request);
        }
        silent.plan("/", Fault::Silent, usize::MAX);
        look_again(&wallet).await;
        let report = soon(wallet.recover_startup_state()).await;
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(
            report.warnings[0].contains(&silent.url),
            "{:?}",
            report.warnings
        );
        assert_eq!((report.wallets, report.minted_amount), (2, 8));
        assert_eq!(balance(&wallet, works).await, before + 8);
        // The one that answers is asked as usual next time, and the silent one gets its pause.
        silent.works_again();
        for mint in &mints {
            mint.requests();
        }
        soon(wallet.load_wallet_overview(true)).await.unwrap();
        assert!(silent.requests().is_empty());
        look_again(&wallet).await;
        soon(wallet.load_wallet_overview(true)).await.unwrap();
    }
}

#[tokio::test]
async fn a_payment_to_a_silent_mint_does_not_keep_the_wallet_busy() {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "one").await;
    let wallet = impatient(&root.path().join("wallet")).await;
    let friend = open(&root.path().join("friend")).await;
    mint.fund(&friend, 64).await;
    mint.fund(&wallet, 8).await;
    let sent = friend.send_payment_token(&mint.url, 21).await.unwrap();
    mint.plan("/v1/swap", Fault::SilentWork, 1);
    mint.plan("/", Fault::Silent, usize::MAX);
    let error = soon(wallet.receive_payment_token(&sent.token))
        .await
        .unwrap_err();
    assert!(error.is::<CashuPaymentUnsettled>(), "{error:#}");
    mint.works_again();
    let came = wallet.receive_payment_token(&sent.token).await.unwrap();
    assert_eq!((came.amount_sat, balance(&wallet, &mint).await), (21, 29));
}

#[tokio::test]
async fn a_silent_mint_does_not_lock_the_rest_of_a_restored_wallet() {
    let root = tempfile::tempdir().unwrap();
    let silent = FlakyMint::start(root.path(), "one").await;
    let works = FlakyMint::start(root.path(), "two").await;
    let folder = root.path().join("wallet");
    let wallet = open(&folder).await;
    silent.fund(&wallet, 64).await;
    works.fund(&wallet, 32).await;
    wallet.create_topup_quote(&works.url, 8).await.unwrap();
    let backup = wallet.export_wallet_database().await.unwrap();
    // The original goes on for a while.
    wallet.send_payment_token(&works.url, 8).await.unwrap();
    let place = root.path().join("restored");
    let seed = FileCashuWalletSeedStore::for_data_dir(&folder);
    let seed = seed.load_seed().unwrap().unwrap();
    fs::create_dir_all(cashu_wallet_dir(&place)).unwrap();
    let seeds = FileCashuWalletSeedStore::for_data_dir(&place);
    seeds.store_seed(&seed).unwrap();
    restore_wallet_database(&place, &backup).unwrap();

    let restored = impatient(&place).await;
    silent.plan("/", Fault::Silent, usize::MAX);
    // This one only says nothing about an old invoice.
    works.plan("/v1/mint/quote", Fault::Silent, usize::MAX);
    let error = soon(restored.review_restored_wallet()).await.unwrap_err();
    assert!(error.to_string().contains(&silent.url), "{error:#}");
    let unfinished = error.downcast::<CashuRestoreUnfinished>().unwrap();
    for mint in &unfinished.mints {
        assert_eq!(
            mint.problem.is_some(),
            mint.mint_url == silent.url,
            "{mint:?}"
        );
    }
    assert!(restored.restored_review_required());
    works.works_again();
    // Money at the other one can be used, and stays usable after a restart.
    drop(restored);
    let restored = impatient(&place).await;
    let sent = soon(restored.send_payment_token(&works.url, 5))
        .await
        .unwrap();
    let review = restored.preview_payment_token_reviewed(&silent.url, 5, "order");
    assert!(soon(review).await.is_err());
    assert!(restored.send_payment_token(&silent.url, 5).await.is_err());
    let back = restored.revoke_pending_payment(&works.url, &sent.operation_id);
    assert_eq!(soon(back).await.unwrap(), 5);

    silent.works_again();
    works.requests();
    let mints = restored.review_restored_wallet().await.unwrap();
    assert_eq!(mints.len(), 1);
    let one = &mints[0];
    assert_eq!(
        (&one.mint_url, one.backup_balance, one.balance),
        (&silent.url, 64, 64)
    );
    assert!(works.requests().is_empty());
    assert!(!restored.restored_review_required());
    restored.send_payment_token(&silent.url, 5).await.unwrap();
}
