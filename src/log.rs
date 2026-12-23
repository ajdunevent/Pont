//! pontd's log lines, which go to the journal. Addresses are left out:
//! they turn up in Pont's own messages and inside errors Proton sends, so
//! every line is filtered rather than each call site trusted.

/// Logs a line to standard error with every address replaced.
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("{}", $crate::log::redact(&format!($($arg)*)))
    };
}

fn local_part(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._%+-'".contains(&b)
}

fn domain_part(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b".-".contains(&b)
}

/// `text` with anything shaped like an email address replaced by
/// `<address>`.
pub fn redact(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'@' {
            i += 1;
            continue;
        }
        let mut start = i;
        while start > copied && local_part(bytes[start - 1]) {
            start -= 1;
        }
        let mut end = i + 1;
        while end < bytes.len() && domain_part(bytes[end]) {
            end += 1;
        }
        // A trailing dot ends the sentence, not the domain.
        while end > i + 1 && bytes[end - 1] == b'.' {
            end -= 1;
        }
        let domain = &text[i + 1..end];
        if start < i && domain.contains('.') {
            out.push_str(&text[copied..start]);
            out.push_str("<address>");
            copied = end;
            i = end;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn addresses_are_replaced() {
        assert_eq!(
            redact("deciding how to send to bob.smith+x@example.co.uk: no key"),
            "deciding how to send to <address>: no key"
        );
        assert_eq!(redact("<a@b.c> and d@e.f."), "<<address>> and <address>.");
        assert_eq!(redact("Port 1143 is in use"), "Port 1143 is in use");
        assert_eq!(
            redact("@everyone at x@localhost"),
            "@everyone at x@localhost"
        );
        assert_eq!(redact("münchen@ü.de"), "münchen@ü.de");
    }
}
