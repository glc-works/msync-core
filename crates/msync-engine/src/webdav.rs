use regex::Regex;
use std::sync::OnceLock;

fn href_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<(?:[a-z0-9_-]+:)?href[^>]*>(.*?)</(?:[a-z0-9_-]+:)?href>").unwrap()
    })
}

/// Extracts `<href>` entries from a WebDAV `PROPFIND` XML multistatus response regardless of namespace prefix.
pub fn parse_webdav_propfind_hrefs(xml: &str) -> Vec<String> {
    href_regex()
        .captures_iter(xml)
        .filter_map(|cap| cap.get(1))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hrefs_across_d_and_default_xml_namespaces() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <D:multistatus xmlns:D="DAV:">
            <D:response><D:href>/dav/devices/</D:href></D:response>
            <D:response><d:href>/dav/devices/dev-android-01/</d:href></D:response>
            <D:response><href>/dav/devices/dev-harmony-01/</href></D:response>
        </D:multistatus>"#;

        assert_eq!(
            parse_webdav_propfind_hrefs(xml),
            vec![
                "/dav/devices/",
                "/dav/devices/dev-android-01/",
                "/dav/devices/dev-harmony-01/",
            ]
        );
    }
}
