use std::borrow::Cow;

#[must_use]
pub fn reverse(s: &str) -> String {
    s.chars().rev().collect()
}

/// Returns the host lowercased only when it contains an uppercase character.
///
/// Rule payloads are stored lowercased and DNS hostnames are case-insensitive, so domain matchers
/// compare against this view; the common all-lowercase ASCII host borrows without allocating.
#[must_use]
pub fn lower_host(host: &str) -> Cow<'_, str> {
    if host.is_ascii() {
        if host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        }
    } else {
        Cow::Owned(host.to_lowercase())
    }
}
