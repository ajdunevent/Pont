//! Pont's daemon: keeps the message list in step with Proton and serves it
//! over IMAP and SMTP on 127.0.0.1.

const USAGE: &str = "usage: pontd [--replace [--posted ID]...]

--replace takes over from a pontd that an update left running; --posted
names a notification it had showing. Pont starts pontd with these itself.
PONT_IMAP_PORT and PONT_SMTP_PORT override the ports in Pont's settings.";

fn main() -> anyhow::Result<()> {
    let mut start = pont::daemon::Start::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match (arg.as_str(), start.replace) {
            ("--replace", _) => start.replace = true,
            ("--posted", true) => match args.next() {
                Some(id) => start.posted.push(id),
                None => anyhow::bail!(USAGE),
            },
            _ => anyhow::bail!(USAGE),
        }
    }
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(pont::daemon::run(pont::app_version(), start));
    // Through the log filter, like every other line pontd writes.
    if let Err(e) = result {
        pont::log!("Error: {e:#}");
        std::process::exit(1);
    }
    Ok(())
}
