//! One payment asks for the mint's details once.
use super::flaky_mint::{balance, one_coin, open, Fault, FlakyMint};
use super::*;

fn details(mint: &FlakyMint) -> Vec<String> {
    let mut requests = mint.requests();
    requests.retain(|path| path == "/v1/info" || path.starts_with("/v1/key"));
    requests
}

#[tokio::test]
async fn a_reviewed_payment_asks_once_for_details() {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "flaky").await;
    let payer = open(&root.path().join("payer")).await;
    mint.fund(&payer, 64).await;
    one_coin(&payer, &mint).await;
    drop(payer);
    let once = ["/v1/info", "/v1/keysets"];
    let payer = open(&root.path().join("payer")).await;
    details(&mint);
    let looking = payer.preview_payment_token_reviewed(&mint.url, 5, "order");
    looking.await.unwrap();
    let paying = payer.send_payment_token_reviewed(&mint.url, 5, 9, "order");
    paying.await.unwrap();
    assert_eq!(details(&mint), once);
    // Without a look before it, and after a restart.
    drop(payer);
    let payer = open(&root.path().join("payer")).await;
    let paying = payer.send_payment_token_reviewed(&mint.url, 7, 9, "other");
    paying.await.unwrap();
    assert_eq!(details(&mint), once);
}

#[tokio::test]
async fn a_lightning_payment_asks_once_for_details() {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "flaky").await;
    let payer = open(&root.path().join("payer")).await;
    let payee = open(&root.path().join("payee")).await;
    mint.fund(&payer, 64).await;
    let invoice = payee.create_topup_quote(&mint.url, 8).await.unwrap();
    drop(payer);
    let payer = open(&root.path().join("payer")).await;
    details(&mint);
    let looking = payer.preview_lightning_payment_reviewed(&mint.url, &invoice.payment_request);
    let review = looking.await.unwrap();
    let paying = payer.confirm_lightning_payment_reviewed(&mint.url, &review.quote_id, 9);
    assert_eq!(paying.await.unwrap().state, "paid");
    assert_eq!(details(&mint), ["/v1/info", "/v1/keysets"]);
}

#[tokio::test]
async fn new_keys_right_after_the_look_change_nothing_for_the_payer() {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "flaky").await;
    let payer = open(&root.path().join("payer")).await;
    mint.fund(&payer, 64).await;
    one_coin(&payer, &mint).await;
    let looking = payer.preview_payment_token_reviewed(&mint.url, 5, "order");
    assert_eq!(looking.await.unwrap().fee_sat, 0);
    mint.set_input_fee(1000).await;
    let paying = payer.send_payment_token_reviewed(&mint.url, 5, 0, "order");
    assert_eq!(paying.await.unwrap().amount_sat, 5);
    assert_eq!(balance(&payer, &mint).await, 59);
}

#[tokio::test]
async fn after_the_mint_refused_a_payment_the_next_try_asks_again() {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "flaky").await;
    let payer = open(&root.path().join("payer")).await;
    mint.fund(&payer, 64).await;
    one_coin(&payer, &mint).await;
    mint.plan("/v1/swap", Fault::Refused, 1);
    let pay = || payer.send_payment_token_reviewed(&mint.url, 5, 0, "order");
    pay().await.unwrap_err();
    details(&mint);
    pay().await.unwrap();
    assert_eq!(details(&mint), ["/v1/info", "/v1/keysets"]);
}
