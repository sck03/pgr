use passgo_rules::{
    Document, Metadata,
    catalog::{self, Group, Kind},
    release,
};
use std::collections::BTreeMap;

fn package(kind: Kind, document: Document) -> Vec<u8> {
    catalog::compile(
        kind,
        Metadata::default(),
        BTreeMap::from([
            (
                "base".into(),
                Group {
                    document,
                    includes: vec![],
                },
            ),
            (
                "alias".into(),
                Group {
                    document: Document::default(),
                    includes: vec!["base".into()],
                },
            ),
            ("empty@attribute".into(), Group::default()),
        ]),
    )
    .expect("compile fixture")
}

#[test]
fn coverage_is_exact_normalized_and_aliases_are_content_identical() {
    let bytes = package(
        Kind::Ip,
        Document::parse(
            b"version=1\ncidrs=['192.0.2.0/25','192.0.2.128/25','192.0.2.1/32','2001:db8::/32']",
        )
        .expect("source"),
    );
    let info = release::inspect(bytes).expect("inspect");
    let base = &info.statistics_by_category["base"];
    assert_eq!((base.ipv4, base.ipv6), (1, 1));
    assert_eq!(base.ipv4_addresses, "256");
    assert_eq!(base.ipv6_addresses, (1u128 << 96).to_string());
    assert_eq!(
        base.records_sha256,
        info.statistics_by_category["alias"].records_sha256
    );
    assert_eq!(info.entries_by_category["empty@attribute"], 0);
}

#[test]
fn domain_statistics_are_derived_after_include_expansion_and_normalization() {
    let bytes = package(Kind::Sites, Document::parse(b"version=1\ndomains=['exact.invalid','sub.example.com']\nsuffixes=['example.com']\nkeywords=['needle']\nregexes=['^test[0-9]+[.]invalid$']").expect("source"));
    let info = release::inspect(bytes).expect("inspect");
    let stats = &info.statistics_by_category["alias"];
    assert_eq!(
        (stats.exact, stats.suffix, stats.keyword, stats.regex),
        (1, 1, 1, 1)
    );
    assert_eq!(info.entries_by_category["alias"], 4);
    assert_eq!(stats.ipv4_addresses, "0");
}

#[test]
fn rejects_default_routes_and_invalid_regex_even_in_unselected_categories() {
    for net in ["0.0.0.0/0", "::/0"] {
        let doc =
            Document::parse(format!("version=1\ncidrs=['{net}']").as_bytes()).expect("source");
        assert!(release::inspect(package(Kind::Ip, doc)).is_err());
    }
    let doc = Document::parse(b"version=1\nregexes=['[']").expect("source");
    assert!(release::inspect(package(Kind::Sites, doc)).is_err());
}

#[test]
fn release_metadata_keeps_the_existing_consumer_contract() {
    use sha2::{Digest, Sha256};
    let sites = release::inspect(package(
        Kind::Sites,
        Document::parse(b"version=1\nsuffixes=['example.com']").expect("source"),
    ))
    .expect("inspect");
    let ip = release::inspect(package(
        Kind::Ip,
        Document::parse(b"version=1\ncidrs=['192.0.2.0/24']").expect("source"),
    ))
    .expect("inspect");
    let (manifest, audit) =
        release::metadata(&BTreeMap::from([("sites.pgr", sites), ("ip.pgr", ip)]))
            .expect("metadata");
    assert!(manifest.len() <= 1024 * 1024);
    let manifest: serde_json::Value = serde_json::from_slice(&manifest).expect("json");
    assert_eq!(manifest["schema"], 1);
    assert_eq!(manifest["format"], "PGC1/PGR1");
    assert_eq!(manifest["verification"]["bytes"], audit.len());
    assert_eq!(
        manifest["verification"]["sha256"],
        hex::encode(Sha256::digest(&audit))
    );
    assert!(
        manifest["packages"]["ip.pgr"]
            .get("statistics_by_category")
            .is_none()
    );
    let audit: serde_json::Value = serde_json::from_slice(&audit).expect("audit");
    assert_eq!(
        audit["packages"]["ip.pgr"]["statistics_by_category"]["base"]["ipv4_addresses"],
        "256"
    );
}
