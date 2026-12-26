//! What an owner, a Space, a relay and an attacker can do with the real Worker.

mod common;

use common::{Browser, ORIGIN, Service, Space, Twist, now};
use reqwest::Method;
use serde_json::json;
use std::collections::HashSet;

const NO_SPACE: &str = "No computer waits with this code";

#[tokio::test]
async fn an_owner_signs_in_each_way_and_the_space_gets_its_certificate() {
    let service = Service::start().await;
    let ways = [
        ("google", "1001"),
        // The same number elsewhere is somebody else.
        ("github", "1001"),
        ("apple", "1001"),
        ("email", "Somebody@Example.com"),
    ];
    let mut accounts = HashSet::new();
    for (n, (how, user)) in (1..).zip(ways) {
        let mut browser = service.browser();
        browser.get("/").await.shows(200, "Continue with Google");
        browser
            .sign_in(how, user)
            .await
            .shows(200, "sei relay login");

        let space = Space::start(&service, n).await;
        assert_eq!(space.collect(&service).await.0, 202, "nobody said yes yet");
        // As somebody types it.
        let typed = format!(" {} ", space.code.to_lowercase().replace('-', " "));
        let page = browser.post("/code", &[("code", &typed)]).await;
        page.shows(200, &space.code);
        let endpoint = data_encoding::HEXLOWER.encode(&space.endpoint());
        let shown: String = page.text.split_whitespace().collect();
        assert!(shown.contains(&endpoint), "{}", page.text);
        assert_eq!(space.collect(&service).await.0, 202, "nobody said yes yet");
        browser
            .post("/confirm", &[("code", &space.code)])
            .await
            .shows(200, "can use the official relay");

        let account = space.account(&service).await;
        // An answer that got lost can be asked for again.
        assert_eq!(space.account(&service).await, account);
        // The next Space of the same person is on the same account.
        let mut later = service.browser();
        later.sign_in(how, &user.to_lowercase()).await;
        let second = Space::start(&service, n + 100).await;
        later.connect(&second).await.shows(200, "Done");
        assert_eq!(second.account(&service).await, account);
        accounts.insert(account);
    }
    assert_eq!(accounts.len(), 4, "each way is an account of its own");
}

#[tokio::test]
async fn a_space_must_prove_its_key_for_every_step() {
    let service = Service::start().await;
    let from = "198.51.100.1";
    let ask = async |body| service.post("/v1/login", body, from).await;
    let refused = |word: &str| json!({ "error": word });
    let space = Space::new(1);
    let good = space.request(now(), ORIGIN);

    let mut forged = good.clone();
    forged["space"] = Space::new(2).request(now(), ORIGIN)["space"].clone();
    assert_eq!(ask(forged).await, (401, refused("bad-signature")));
    let mut moved = good.clone();
    moved["time"] = (now() + 1000).into();
    assert_eq!(ask(moved).await, (401, refused("bad-signature")));
    // What it signed for another service.
    let elsewhere = space.request(now(), "https://id.example.com");
    assert_eq!(ask(elsewhere).await, (401, refused("bad-signature")));
    for wrong in [now() - 310, now() + 310] {
        let old = space.request(wrong, ORIGIN);
        assert_eq!(ask(old).await, (401, refused("wrong-clock")));
    }
    // The point of order one signs everything that a careless check accepts.
    let mut weak = good.clone();
    weak["space"] = format!("01{}", "00".repeat(31)).into();
    weak["signature"] = format!("01{}", "00".repeat(63)).into();
    assert_eq!(ask(weak).await, (401, refused("bad-signature")));
    for broken in [json!({}), json!([]), json!({ "space": "zz" })] {
        assert_eq!(ask(broken).await, (400, refused("bad-request")));
    }
    let long = json!({ "space": "a".repeat(5000) });
    assert_eq!(ask(long).await, (413, refused("bad-request")));

    // The example in docs/interfaces.md: only its time is over.
    let document = include_str!("../../../docs/interfaces.md");
    let (_, example) = document.split_once("An example for a test").unwrap();
    let (_, example) = example.split_once("```text").unwrap();
    let digits: Vec<_> = example
        .split_whitespace()
        .filter(|word| word.len() == 64)
        .collect();
    let example = |signature: usize| {
        json!({
            "space": digits[0],
            "login": "606162636465666768696a6b6c6d6e6f",
            "time": 1_800_000_000,
            "signature": digits[signature].to_owned() + digits[signature + 1],
        })
    };
    assert_eq!(ask(example(1)).await, (401, refused("wrong-clock")));
    let (status, answer) = service.post("/v1/certificate", example(3), from).await;
    assert_eq!((status, answer), (404, refused("unknown")));

    assert_eq!(ask(good.clone()).await.0, 200);
    assert_eq!(ask(good).await, (409, refused("used")), "sent again");

    // Somebody who saw the login cannot collect for it.
    let collect = async |body| service.post("/v1/certificate", body, from).await;
    let mut thief = Space::new(2);
    thief.login = space.login;
    assert_eq!(
        collect(thief.collection(ORIGIN)).await,
        (404, refused("unknown"))
    );
    let mut forged = thief.collection(ORIGIN);
    forged["space"] = space.collection(ORIGIN)["space"].clone();
    assert_eq!(collect(forged).await, (401, refused("bad-signature")));
    // One signature does not stand for the other.
    assert_eq!(
        collect(space.request(now(), ORIGIN)).await,
        (401, refused("bad-signature"))
    );
    assert_eq!(collect(space.collection(ORIGIN)).await.0, 202);
}

#[tokio::test]
async fn a_code_works_once_and_for_ten_minutes() {
    let service = Service::start().await;
    let mut owner = service.browser();
    owner.sign_in("google", "1").await;
    let mut other = service.browser();
    other.sign_in("google", "2").await;

    let space = Space::start(&service, 1).await;
    owner.connect(&space).await.shows(200, "Done");
    let account = space.account(&service).await;
    let code = [("code", space.code.as_str())];
    other.post("/code", &code).await.shows(400, NO_SPACE);
    other.post("/confirm", &code).await.shows(400, NO_SPACE);
    assert_eq!(space.account(&service).await, account);
    // Trying did not make an account.
    let accounts = service.sql("SELECT account FROM accounts").await;
    assert_eq!(accounts, json!([{ "account": account }]));

    let late = Space::start(&service, 2).await;
    service.age(600).await;
    let code = [("code", late.code.as_str())];
    owner.post("/code", &code).await.shows(400, NO_SPACE);
    owner.post("/confirm", &code).await.shows(400, NO_SPACE);
    assert_eq!(late.collect(&service).await.0, 404);
    assert_eq!(space.collect(&service).await.0, 404);
}

#[tokio::test]
async fn codes_cannot_be_found_by_trying() {
    let service = Service::start().await;
    let space = Space::start(&service, 1).await;
    let right = [("code", space.code.as_str())];
    let wrong = [("code", "BBBB-BBBB")];
    let mut one = service.browser();
    one.sign_in("google", "1").await;
    for _ in 0..5 {
        one.post("/code", &wrong).await.shows(400, NO_SPACE);
    }
    // From anywhere, and with either form.
    one.address = "192.0.2.99".into();
    one.post("/code", &right).await.shows(429, "too many tries");
    one.post("/confirm", &right)
        .await
        .shows(429, "too many tries");

    // A right code, which anybody gets from a computer of their own, does not give new tries.
    let mut patient = service.browser();
    patient.address = "192.0.2.3".into();
    patient.sign_in("google", "8").await;
    let own = Space::start(&service, 2).await;
    for _ in 0..4 {
        patient.post("/code", &wrong).await.shows(400, NO_SPACE);
    }
    patient.connect(&own).await.shows(200, "Done");
    patient.post("/code", &wrong).await.shows(400, NO_SPACE);
    patient.post("/code", &wrong).await.shows(429, "too many");

    // With many accounts at one address: 30 tries, 5 of them above.
    let mut address = service.browser();
    for user in 2..7 {
        address.sign_in("google", &user.to_string()).await;
        for _ in 0..5 {
            address.post("/code", &wrong).await.shows(400, NO_SPACE);
        }
    }
    address.sign_in("google", "7").await;
    address
        .post("/code", &right)
        .await
        .shows(429, "too many tries");
    address.address = "192.0.2.2".into();
    address.connect(&space).await.shows(200, "Done");

    // Logins are counted by address too. An IPv6 network is one.
    for n in 0..21 {
        let mut space = Space::new(50);
        space.login = [100 + n; 16];
        let from = format!("2001:db8:1:2:{n}::1");
        let request = space.request(now(), ORIGIN);
        let (status, answer) = service.post("/v1/login", request, &from).await;
        assert_eq!(status, if n < 20 { 200 } else { 429 }, "{n}: {answer}");
    }
    let request = Space::new(51).request(now(), ORIGIN);
    let (status, _) = service.post("/v1/login", request, "2001:db8:1:3::1").await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn a_code_by_mail_is_for_one_browser_and_a_few_tries() {
    let service = Service::start().await;
    let (address, code) = ("a@example.com", "/email/code");
    let ask =
        async |browser: &mut Browser, to: &str| browser.post("/email", &[("email", to)]).await;
    let mut owner = service.browser();
    // Known addresses and new ones get the same answer.
    let first = ask(&mut owner, address).await;
    let right = service.others.mail_code(address);
    owner
        .post(code, &[("code", &right)])
        .await
        .shows(200, "Connect");
    let space = Space::start(&service, 1).await;
    owner.connect(&space).await.shows(200, "Done");
    let mut again = service.browser();
    let known = ask(&mut again, address).await;
    assert_eq!((first.status, first.text), (known.status, known.text));
    // Nobody can learn how an address is stored by asking for a code for it.
    let stored = service.sql("SELECT digest FROM accounts").await;
    let stored = stored[0]["digest"].as_str().unwrap();
    let cookie = again.cookies["__Host-mail"].as_bytes();
    let cookie = data_encoding::BASE64URL_NOPAD.decode(cookie).unwrap();
    assert!(!String::from_utf8_lossy(&cookie).contains(stored));

    // Used once, with everything that the browser had then.
    let mut before = again.clone();
    let right = service.others.mail_code(address);
    let right = [("code", right.as_str())];
    again.post(code, &right).await.shows(200, "Connect");
    before.post(code, &right).await.shows(400, "not the code");
    // In another browser, even one that waits for a code too.
    let mut thief = service.browser();
    thief.post(code, &right).await.shows(400, "not the code");
    ask(&mut thief, "thief@example.com").await;
    ask(&mut again, address).await;
    let right = service.others.mail_code(address);
    let right = [("code", right.as_str())];
    thief.post(code, &right).await.shows(400, "not the code");
    // Five wrong ones end it.
    for _ in 0..5 {
        again
            .post(code, &[("code", "0000 0000")])
            .await
            .shows(400, "not the code");
    }
    again.post(code, &right).await.shows(429, "too many tries");

    // Five messages in an hour to one address, whoever asks.
    let mut many = service.browser();
    many.address = "192.0.2.50".into();
    ask(&mut many, address).await.shows(200, "We sent");
    ask(&mut many, address).await.shows(200, "We sent");
    let sent = service.others.mails();
    ask(&mut many, address).await.shows(429, "too many tries");
    ask(&mut many, "A@EXAMPLE.com").await.shows(429, "too many");
    assert_eq!(service.others.mails(), sent);
    // Twenty from one address.
    for n in 0..16 {
        let to = format!("b{n}@example.com");
        ask(&mut many, &to).await.shows(200, "We sent");
    }
    ask(&mut many, "c@example.com")
        .await
        .shows(429, "too many tries");
    for wrong in [
        "",
        "a",
        "a@b",
        "a@b.c, d@e.f",
        "a b@c.de",
        "<a@b.cd>",
        "a@@b.cd",
    ] {
        let mut browser = service.browser();
        browser.address = "192.0.2.51".into();
        ask(&mut browser, wrong).await.shows(400, "mail address");
    }
}

#[tokio::test]
async fn other_websites_cannot_use_a_session() {
    let service = Service::start().await;
    let mut owner = service.browser();
    owner.sign_in("google", "1").await;
    let kept = Space::start(&service, 1).await;
    owner.connect(&kept).await.shows(200, "Done");
    let space = Space::start(&service, 2).await;
    let form = [("code", space.code.as_str()), ("email", "a@example.com")];
    for path in [
        "/code",
        "/confirm",
        "/account/delete",
        "/sign-out",
        "/email",
        "/email/code",
    ] {
        for origin in [
            None,
            Some("null"),
            Some("https://example.com"),
            Some("https://sei.dev"),
            Some("https://id.sei.dev.example.com"),
        ] {
            let page = owner.once(Method::POST, path, &form, origin).await;
            page.shows(403, "from another website");
        }
        // Nor does opening the address do anything.
        if path != "/email" {
            owner.get(path).await.shows(404, "no such page");
        }
    }
    kept.account(&service).await;
    assert_eq!(space.collect(&service).await.0, 202);
    assert_eq!(service.others.mails(), 0);

    // Without a session no page does anything.
    let mut stranger = service.browser();
    for path in ["/code", "/confirm", "/account/delete"] {
        stranger.post(path, &form).await.shows(401, "Sign in first");
    }
    // Nor with one that somebody made up or changed.
    let mut forged = owner.cookies["__Host-session"].clone();
    forged.replace_range(5..6, if &forged[5..6] == "A" { "B" } else { "A" });
    stranger.cookies.insert("__Host-session".into(), forged);
    stranger.post("/code", &form).await.shows(401, "Sign in");

    let page = owner.get("/").await;
    for (name, value) in [
        ("Content-Security-Policy", "default-src 'none'"),
        ("Content-Security-Policy", "frame-ancestors 'none'"),
        ("Content-Security-Policy", "form-action 'self'"),
        ("Cache-Control", "no-store"),
        ("Strict-Transport-Security", "max-age="),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "same-origin"),
    ] {
        let sent = page.headers[name].to_str().unwrap();
        assert!(sent.contains(value), "{name}: {sent}");
    }
    assert!(!page.text.contains("<script") && !page.text.contains("src="));

    owner.post("/sign-out", &[]).await.shows(200, "Continue");
    owner.post("/code", &form).await.shows(401, "Sign in first");
}

#[tokio::test]
async fn a_sign_in_ends_only_where_and_how_it_began() {
    let service = Service::start().await;
    service.others.user("1");
    const UNFINISHED: &str = "did not finish";
    for provider in ["google", "github", "apple"] {
        let mut victim = service.browser();
        let back = victim.way_back(provider).await;
        // Somebody else's browser, which is how an attacker would sign a victim in as themselves.
        let mut other = service.browser();
        other.get(back.as_str()).await.shows(400, UNFINISHED);
        other.way_back(provider).await;
        other.get(back.as_str()).await.shows(400, UNFINISHED);
        // At the address of another provider.
        let wrong = if provider == "google" {
            "apple"
        } else {
            "google"
        };
        let moved = back.as_str().replace(provider, wrong);
        victim.get(&moved).await.shows(400, UNFINISHED);
        for (from, to) in [
            ("state=", "state=x"),
            ("state=", "other="),
            ("code=", "error="),
        ] {
            let changed = back.as_str().replace(from, to);
            victim.get(&changed).await.shows(400, UNFINISHED);
        }
        let mut late = victim.clone();
        victim.get(back.as_str()).await.shows(200, "Connect");
        // The provider takes a code once.
        late.get(back.as_str()).await.shows(400, UNFINISHED);

        // A code of another sign-in, put into this one.
        let theirs = service.browser().way_back(provider).await;
        let mut mixed = service.browser();
        let mine = mixed.way_back(provider).await;
        let code = |url: &reqwest::Url| url.query_pairs().next().unwrap().1.into_owned();
        let mixed_url = mine.as_str().replace(&code(&mine), &code(&theirs));
        let page = mixed.get(&mixed_url).await;
        assert!(!page.status.is_success(), "{provider}: {}", page.text);
    }
    for twist in [Twist::Nonce, Twist::Audience, Twist::Issuer, Twist::Expired] {
        service.others.twist(twist);
        for provider in ["google", "apple"] {
            let mut browser = service.browser();
            let page = browser.get(&format!("/sign-in/{provider}")).await;
            assert_eq!(page.status, 400, "{provider} {twist:?}");
        }
    }
    service.others.twist(Twist::None);

    // Whatever a request says about where it goes, the way back is ours. The provider here knows
    // no other address.
    let answer = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!(
            "{}/sign-in/google?redirect_uri=https://example.com&next=https://example.com",
            service.url
        ))
        .header("Host", "example.com")
        .header("X-Forwarded-Host", "example.com")
        .send()
        .await
        .unwrap();
    let to = answer.headers()["Location"].to_str().unwrap();
    assert!(to.starts_with(&service.others.url), "{to}");
    assert_eq!(
        reqwest::get(to.replace("callback", "x"))
            .await
            .unwrap()
            .status(),
        400
    );
    let ours = "redirect_uri=https%3A%2F%2Fid.sei.dev%2Fcallback%2Fgoogle&";
    assert!(to.contains(ours) && !to.contains("example.com"), "{to}");
}

#[tokio::test]
async fn a_blocked_account_stays_blocked_and_a_deleted_one_ends() {
    let service = Service::start().await;
    let (mut bad, mut good) = (service.browser(), service.browser());
    bad.sign_in("google", "bad").await;
    good.sign_in("google", "good").await;
    let (first, second) = (
        Space::start(&service, 1).await,
        Space::start(&service, 2).await,
    );
    bad.connect(&first).await.shows(200, "Done");
    good.connect(&second).await.shows(200, "Done");
    let blocked = first.account(&service).await;
    let deleted = second.account(&service).await;
    assert_eq!(service.block_list(0).await, json!([]));

    // As README.md says.
    let block = format!("UPDATE accounts SET blocked_at = unixepoch() WHERE account = '{blocked}'");
    service.sql(&block).await;
    let entry = json!({ "number": 1, "account": blocked });
    assert_eq!(service.block_list(0).await, json!([entry]));
    const BLOCKED: &str = "This account is blocked";
    // With the session from before.
    let third = Space::start(&service, 3).await;
    bad.connect(&third).await.shows(403, BLOCKED);
    assert_eq!(third.collect(&service).await.0, 202);
    bad.post("/account/delete", &[]).await.shows(403, BLOCKED);
    // Signed in again.
    bad.sign_in("google", "bad").await.shows(403, BLOCKED);
    service
        .browser()
        .sign_in("google", "bad")
        .await
        .shows(403, BLOCKED);
    // Nor does a login that was confirmed before give a certificate now.
    let refused = (403, json!({ "error": "blocked" }));
    assert_eq!(first.collect(&service).await, refused);

    good.get("/account").await.shows(200, "cannot be undone");
    let mut elsewhere = good.clone();
    good.post("/account/delete", &[])
        .await
        .shows(200, "deleted");
    good.get("/").await.shows(200, "Continue with Google");
    let end = json!({ "number": 2, "account": deleted });
    assert_eq!(service.block_list(0).await, json!([entry, end]));
    assert_eq!(service.block_list(1).await, json!([end]));
    assert_eq!(service.block_list(2).await, json!([]));
    assert_eq!(second.collect(&service).await.0, 404);
    let rows = service.sql("SELECT account FROM accounts").await;
    assert_eq!(rows, json!([{ "account": blocked }]));
    // Once more is nothing.
    elsewhere
        .post("/account/delete", &[])
        .await
        .shows(200, "deleted");
    assert_eq!(service.block_list(2).await, json!([]));
    // They may come back, as somebody new.
    good.sign_in("google", "good").await.shows(200, "Connect");
    let fourth = Space::start(&service, 4).await;
    good.connect(&fourth).await.shows(200, "Done");
    assert_ne!(fourth.account(&service).await, deleted);
    for wrong in ["", "?after=", "?after=-1", "?after=x"] {
        let url = format!("{}/v1/blocked{wrong}", service.url);
        assert_eq!(reqwest::get(url).await.unwrap().status(), 400, "{wrong}");
    }
}

#[tokio::test]
async fn nothing_private_is_kept_or_logged() {
    let service = Service::start().await;
    let mut private = vec![
        "private.name".to_owned(),
        "private-name".to_owned(),
        "private-code".to_owned(),
        "private-sub".to_owned(),
        "7700112233".to_owned(),
        "203.0.113".to_owned(),
    ];
    for (n, (how, user)) in (1..).zip([
        ("email", "private.name@example.com"),
        ("google", "private-sub"),
        ("github", "7700112233"),
    ]) {
        let mut browser = service.browser();
        browser.address = "203.0.113.77".into();
        browser.sign_in(how, user).await.shows(200, "Connect");
        let space = Space::start(&service, n).await;
        browser.connect(&space).await.shows(200, "Done");
        let certificate = space.collect(&service).await.1;
        private.push(certificate["certificate"].as_str().unwrap().into());
        private.push(space.code.clone());
        private.push(space.code.replace('-', ""));
        private.extend(browser.cookies.into_values());
    }
    private.push(service.others.mail_code("private.name@example.com"));
    // What fails says no more.
    service.sql("ALTER TABLE accounts RENAME TO gone").await;
    let mut browser = service.browser();
    let page = browser.sign_in("google", "private-sub").await;
    page.shows(500, "Something went wrong");
    service.sql("ALTER TABLE gone RENAME TO accounts").await;
    service.others.user("private-sub");
    browser
        .get("/callback/google?code=private-code&state=1")
        .await;

    let output = service.output.lock().unwrap().clone();
    assert!(output.contains("failed: "), "{output}");
    // Before anything has expired, in every page of the files of the database.
    let mut files = vec![];
    let mut folders = vec![service.state.path().join("v3/d1")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                files.push(std::fs::read(path).unwrap());
            }
        }
    }
    let kept = String::from_utf8_lossy(&files.concat()).into_owned();
    assert!(
        kept.contains("created_at"),
        "the database is somewhere else"
    );
    for text in private {
        assert!(!output.contains(&text), "{text} is in the log");
        assert!(!kept.contains(&text), "{text} is in the database");
    }

    // After a while only the accounts are left, with four facts each.
    service.age(600).await;
    let run = format!("{}/cdn-cgi/local/scheduled", service.url);
    assert_eq!(reqwest::get(run).await.unwrap().status(), 200);
    let left = "SELECT (SELECT count(*) FROM logins) AS logins, \
                (SELECT count(*) FROM counters WHERE expires <= unixepoch()) AS counters";
    assert_eq!(
        service.sql(left).await,
        json!([{ "logins": 0, "counters": 0 }])
    );
    let accounts = service.sql("SELECT * FROM accounts").await;
    assert_eq!(accounts.as_array().unwrap().len(), 3);
    let columns: Vec<_> = accounts[0].as_object().unwrap().keys().collect();
    assert_eq!(columns, ["account", "blocked_at", "created_at", "digest"]);
}
