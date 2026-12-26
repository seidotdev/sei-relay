//! The relay and the real sign-in service together.

#[allow(dead_code)]
mod common;
#[allow(dead_code, unused_imports)]
#[path = "../../sei-sign-in/tests/common/mod.rs"]
mod sign_in;

use common::{ended, key, plain, raw};
use sign_in::{Service, Space};

#[tokio::test(flavor = "multi_thread")]
async fn the_relay_lets_in_who_signed_in_until_the_account_ends() {
    let service = Service::start().await;
    let state = tempfile::tempdir().unwrap();
    // What the operator gives a relay.
    let public = Space::new(33).endpoint();
    let account_key = format!("3:{}", data_encoding::HEXLOWER.encode(&public));
    let list = format!("{}/v1/blocked", service.url);
    let options = [
        "--account-key",
        &account_key,
        "--block-list",
        &list,
        "--block-list-every",
        "1",
        "--state",
        state.path().to_str().unwrap(),
        "--month-egress",
        "0",
    ];
    let (relay, url) = plain(&options).await;

    let mut certificates = vec![];
    let mut browsers = vec![];
    for n in 1..4 {
        let space = Space::start(&service, n).await;
        let mut browser = service.browser();
        browser.sign_in("google", &n.to_string()).await;
        browser.connect(&space).await.shows(200, "Done");
        let answer = space.collect(&service).await.1;
        certificates.push(answer["certificate"].as_str().unwrap().to_owned());
        browsers.push(browser);
        if n == 1 {
            let account = space.account(&service).await;
            let refused = raw(&url, key(1), None).await.unwrap_err();
            assert!(refused.contains("sign-in-needed"), "{refused}");
            assert!(raw(&url, key(9), Some(&certificates[0])).await.is_err());
            let mut connected = raw(&url, key(1), Some(&certificates[0])).await.unwrap();
            let block = "UPDATE accounts SET blocked_at = unixepoch() WHERE account = ";
            service.sql(&format!("{block}'{account}'")).await;
            ended(&mut connected).await;
        }
    }
    let refused = raw(&url, key(1), Some(&certificates[0])).await.unwrap_err();
    assert!(refused.contains("blocked"), "{refused}");

    let mut second = raw(&url, key(2), Some(&certificates[1])).await.unwrap();
    browsers[1]
        .post("/account/delete", &[])
        .await
        .shows(200, "deleted");
    ended(&mut second).await;

    // Without the sign-in service, who has a certificate goes on, and who is blocked stays out.
    drop(browsers);
    drop(service);
    raw(&url, key(3), Some(&certificates[2])).await.unwrap();
    for n in [1, 2] {
        let certificate = &certificates[usize::from(n) - 1];
        let refused = raw(&url, key(n), Some(certificate)).await.unwrap_err();
        assert!(refused.contains("blocked"), "{refused}");
    }
    relay.stop().await;
}
