//! Bridge's port choice (internal/vault/types_settings.go and its ports
//! package): count up from Bridge's defaults past ports in use, once, the
//! first time pontd listens. GNOME Online Accounts fills in Bridge's ports
//! for Proton addresses, from Thunderbird's autoconfig database.

use std::net::TcpListener;

pub const IMAP_DEFAULT: u16 = 1143;
pub const SMTP_DEFAULT: u16 = 1025;

/// A port is in use if either the loopback address or every address
/// refuses a listener, as in Bridge's `IsPortFree`.
pub fn is_free(port: u16) -> bool {
    port != 0
        && TcpListener::bind(("127.0.0.1", port)).is_ok()
        && TcpListener::bind(("0.0.0.0", port)).is_ok()
}

/// Bridge's `FindFreePortFrom`: after the last port it wraps to 1, and if
/// every port is taken it settles on `start`.
pub fn find_free_from(start: u16, exclude: &[u16]) -> u16 {
    let mut port = start;
    let mut wrapped = false;
    while exclude.contains(&port) || !is_free(port) {
        port = port.wrapping_add(1);
        if port == 0 {
            if wrapped {
                return start;
            }
            wrapped = true;
            port = 1;
        }
    }
    port
}

/// (IMAP, SMTP).
pub fn choose() -> (u16, u16) {
    let imap = find_free_from(IMAP_DEFAULT, &[]);
    let smtp = find_free_from(SMTP_DEFAULT, &[imap]);
    (imap, smtp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_ports_in_use() {
        let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let taken = held.local_addr().unwrap().port();
        let next = find_free_from(taken, &[]);
        assert_ne!(next, taken);
        assert!(next > taken || next < 1024);
        assert_ne!(find_free_from(next, &[next]), next);
    }
}
