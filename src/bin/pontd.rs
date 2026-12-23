//! Pont's daemon: keeps the message list in step with Proton and serves it
//! over IMAP and SMTP on 127.0.0.1.

fn main() -> anyhow::Result<()> {
    if std::env::args().len() > 1 {
        anyhow::bail!(
            "usage: pontd\n\nPONT_IMAP_PORT and PONT_SMTP_PORT override the ports in Pont's settings."
        );
    }
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(pont::daemon::run(pont::app_version()));
    // Through the log filter, like every other line pontd writes.
    if let Err(e) = result {
        pont::log!("Error: {e:#}");
        std::process::exit(1);
    }
    Ok(())
}
