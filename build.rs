fn main() {
    pins();
    // The window's resources; the command line and pontd need none.
    #[cfg(feature = "gui")]
    glib_build_tools::compile_resources(&["data"], "data/pont.gresource.xml", "pont.gresource");
}

/// Proton's pinned TLS keys, taken from Bridge's own list so they are never
/// copied by hand. A build without them fails rather than trusting anything.
fn pins() {
    const SOURCE: &str = "third_party/proton-bridge/dialer_pinning.go";
    println!("cargo:rerun-if-changed={SOURCE}");
    let text = std::fs::read_to_string(SOURCE).expect("reading Bridge's pin list");
    let list = text
        .split_once("TrustedAPIPins")
        .and_then(|(_, rest)| rest.split_once('{'))
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(list, _)| list)
        .unwrap_or_else(|| panic!("{SOURCE} no longer has a TrustedAPIPins list; adjust build.rs"));
    let pins: Vec<&str> = list
        .split("pin-sha256=\"")
        .skip(1)
        .filter_map(|rest| rest.split_once('"').map(|(pin, _)| pin))
        .collect();
    assert!(
        !pins.is_empty(),
        "no pins found in {SOURCE}; adjust build.rs"
    );
    for pin in &pins {
        // Base64 of a 32-byte SHA-256 digest.
        assert!(
            pin.len() == 44
                && pin.ends_with('=')
                && pin[..43]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'),
            "{pin:?} in {SOURCE} is not a SHA-256 pin"
        );
    }
    let body: String = pins.iter().map(|p| format!("    {p:?},\n")).collect();
    let out = std::path::Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("pins.rs");
    std::fs::write(
        out,
        format!("pub const PINS: [&str; {}] = [\n{body}];\n", pins.len()),
    )
    .expect("writing the pins");
}
