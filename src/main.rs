//! Pont's window. The daemon is `pontd`.

#[cfg(feature = "gui")]
mod background;
#[cfg(feature = "gui")]
mod ui;

#[cfg(feature = "gui")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let service = match args.as_slice() {
        [] => false,
        [flag] if flag == "--gapplication-service" => true,
        _ => {
            eprintln!("usage: pont\n\nPont is used through its window; the daemon is pontd.");
            std::process::exit(2);
        }
    };
    if ui::run(service) != gtk::glib::ExitCode::SUCCESS {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "gui"))]
fn main() {
    eprintln!("This pont was built without its window; run pontd.");
    std::process::exit(2);
}
