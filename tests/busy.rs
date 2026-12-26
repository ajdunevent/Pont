//! The busy count is shared by the whole process, so this test has a test
//! binary to itself.

use pont::busy::{quiet, saved, saving, working};
use std::time::Duration;

#[tokio::test(start_paused = true)]
async fn quiet_waits_for_work_and_a_quiet_period() {
    let period = Duration::from_secs(10);
    let start = tokio::time::Instant::now();

    // Nothing busy: returns after the period.
    quiet(period).await;
    assert_eq!(start.elapsed(), period);

    // Busy work holds it until the work ends, then the period runs.
    let start = tokio::time::Instant::now();
    let guard = working();
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(guard);
    });
    quiet(period).await;
    assert_eq!(start.elapsed(), Duration::from_secs(40));
    release.await.unwrap();

    // Work that starts and ends during the period starts it over.
    let start = tokio::time::Instant::now();
    let blip = tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(working());
    });
    quiet(period).await;
    assert_eq!(start.elapsed(), Duration::from_secs(15));
    blip.await.unwrap();

    // A pending save also holds it, and `saved` waits only for saves.
    let start = tokio::time::Instant::now();
    let save = saving();
    let work = working();
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(save);
    });
    assert!(saved(Duration::from_secs(60)).await);
    assert_eq!(start.elapsed(), Duration::from_secs(3));
    drop(work);
    release.await.unwrap();
    assert!(saved(Duration::from_secs(1)).await);
}
