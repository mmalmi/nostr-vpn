//! What a payment is said to cost is what leaves the wallet, and the recipient keeps the whole amount.
use super::flaky_mint::{balance, one_coin, open, FlakyMint};
use super::*;

#[tokio::test]
async fn the_fee_is_what_leaves_the_wallet_besides_the_amount() {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "one").await;
    // 0.4 sats for each coin.
    mint.set_input_fee(400).await;
    let url = &mint.url;
    let wallet = open(&root.path().join("wallet")).await;
    let friend = open(&root.path().join("friend")).await;
    mint.fund(&wallet, 2000).await;
    mint.fund(&friend, 64).await;
    for amount in [1, 4, 6, 7, 14, 23] {
        for whole in [false, true] {
            if whole {
                one_coin(&wallet, &mint).await;
            }
            let case = format!("{amount} sat, one coin: {whole}");
            let before = balance(&wallet, &mint).await;
            let sent = wallet.send_payment_token(url, amount).await.unwrap();
            let after = balance(&wallet, &mint).await;
            assert_eq!(before - after, amount + sent.send_fee_sat, "{case}");
            let came = friend.receive_payment_token(&sent.token).await.unwrap();
            assert!(came.amount_sat >= amount, "{case}");

            let review = (wallet
                .preview_payment_token_reviewed(url, amount, &case)
                .await)
                .unwrap();
            let sent = wallet.send_payment_token_reviewed(url, amount, review.fee_sat, &case);
            assert_eq!(sent.await.unwrap().send_fee_sat, review.fee_sat);
            let left = balance(&wallet, &mint).await;
            assert_eq!(after - left, review.max_total_sat, "reviewed: {case}");

            let invoice = friend.create_topup_quote(url, amount).await.unwrap();
            let look = wallet.preview_lightning_payment_reviewed(url, &invoice.payment_request);
            let look = look.await.unwrap();
            let paid = wallet.confirm_lightning_payment_reviewed(url, &look.quote_id, look.fee_sat);
            let paid = amount + paid.await.unwrap().fee_sat.unwrap();
            assert_eq!(
                left - balance(&wallet, &mint).await,
                paid,
                "Lightning: {case}"
            );
        }
    }
}
