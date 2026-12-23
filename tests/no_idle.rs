//! IDLE is neither advertised nor accepted: Proton has no push, so the mail
//! client's own schedule decides when Pont checks.

mod common;

use common::{Client, Fake};
use std::sync::Arc;

#[tokio::test]
async fn idle_is_refused() {
    let store = common::new_store();
    let addr = common::start(store, Arc::new(Fake::new())).await;
    let mut c = Client::connect(addr).await;
    assert!(
        c.command("a", "LOGIN u p")
            .await
            .last()
            .unwrap()
            .starts_with("a OK")
    );
    let caps = c.command("b", "CAPABILITY").await;
    assert!(caps[0].starts_with("* CAPABILITY"), "{caps:?}");
    assert!(!caps[0].contains("IDLE"), "{caps:?}");
    c.command("c", "SELECT INBOX").await;
    let idle = c.command("d", "IDLE").await;
    assert!(idle.last().unwrap().starts_with("d BAD"), "{idle:?}");
    // The connection still works afterwards.
    assert!(
        c.command("e", "NOOP")
            .await
            .last()
            .unwrap()
            .starts_with("e OK")
    );
}
