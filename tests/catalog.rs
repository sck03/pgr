use passgo_rules::{
    Document, Metadata, RuleSet,
    catalog::{self, Catalog, Group, Kind},
    upstream,
};
use std::collections::BTreeMap;
fn group(text: &[u8], includes: &[&str]) -> Group {
    Group {
        document: if text.is_empty() {
            Document::default()
        } else {
            Document::parse(text).expect("fixture")
        },
        includes: includes.iter().map(|s| s.to_string()).collect(),
    }
}
#[test]
fn category_dependencies_and_patterns_preserve_semantics() {
    let groups = BTreeMap::from([
        ("base".into(), group(b"version=1\nsuffixes=['example.com']\nkeywords=['needle']\nregexes=['^test[0-9]+[.]invalid$']", &[])),
        ("service".into(), group(b"version=1\ndomains=['exact.invalid']", &["base"])),
        ("empty".into(), group(b"", &[])),
    ]);
    let bytes = catalog::compile(Kind::Sites, Metadata::default(), groups).expect("compile");
    let book = Catalog::decode(bytes.clone()).expect("decode");
    let set = RuleSet::from_document(book.document("service").expect("expand")).expect("index");
    for name in [
        "sub.example.com",
        "exact.invalid",
        "a-needle.invalid",
        "test42.invalid",
    ] {
        assert!(set.matches(name), "{name}");
    }
    for name in ["evil-example.com", "sub.exact.invalid", "testxx.invalid"] {
        assert!(!set.matches(name), "{name}");
    }
    assert!(
        !RuleSet::from_document(book.document("empty").expect("empty"))
            .expect("index")
            .matches("example.com")
    );
    assert!(book.document("missing").is_err());
    for end in 0..bytes.len() {
        assert!(Catalog::decode(bytes[..end].to_vec()).is_err());
    }
    for at in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert!(Catalog::decode(bad).is_err());
    }
}
#[test]
fn rejects_missing_cycles_deep_graphs_and_wrong_kind() {
    for links in [vec![("a", "missing")], vec![("a", "b"), ("b", "a")]] {
        let groups = links
            .into_iter()
            .map(|(a, b)| (a.into(), group(b"", &[b])))
            .collect();
        assert!(catalog::compile(Kind::Sites, Metadata::default(), groups).is_err());
    }
    // A shared completed-node cache must not hide a long path through earlier roots.
    let mut groups = BTreeMap::new();
    for n in 0..67 {
        groups.insert(format!("a{n:03}"), group(b"", &[]));
        if n != 0 {
            groups
                .get_mut(&format!("a{n:03}"))
                .expect("node")
                .includes
                .push(format!("a{:03}", n - 1));
        }
    }
    assert!(catalog::compile(Kind::Sites, Metadata::default(), groups).is_err());
    let groups = BTreeMap::from([(
        "bad".into(),
        group(b"version=1\ncidrs=['192.0.2.0/24']", &[]),
    )]);
    assert!(catalog::compile(Kind::Sites, Metadata::default(), groups).is_err());
}
#[test]
fn imports_include_attributes_affiliations_and_dual_stack_asn() {
    let files = BTreeMap::from([
        (
            "data/base".into(),
            b"domain:example.com @cn &affiliate\nfull:exact.invalid\n".to_vec(),
        ),
        ("data/filtered".into(), b"include:base @cn\n".to_vec()),
        ("data/all".into(), b"include:base\n".to_vec()),
    ]);
    let bytes = upstream::sites(&files, Document::default(), Metadata::default()).expect("import");
    let book = Catalog::decode(bytes).expect("catalog");
    for name in ["filtered", "base@cn", "affiliate", "all"] {
        let set = RuleSet::from_document(book.document(name).expect("category")).expect("index");
        assert!(set.matches("www.example.com"));
        assert_eq!(set.matches("exact.invalid"), name == "all");
    }
    let json = br#"{"asn":714,"prefixes":{"ipv4":["192.0.2.0/24"],"ipv6":["2001:db8::/32"]}}"#;
    let set = RuleSet::from_document(upstream::asn(json, 714).expect("asn")).expect("set");
    assert!(set.matches("192.0.2.1"));
    assert!(set.matches("2001:db8::1"));
    assert!(upstream::asn(json, 8075).is_err());
}

#[test]
fn adaway_hosts_are_exact_safe_and_joined_into_compat_category() {
    let source = b"# AdAway default blocklist\n127.0.0.1 localhost\n::1 localhost\n0.0.0.0 Ads.Example.com\n127.0.0.1 tracker.example.net\n";
    let ads = upstream::adaway_hosts(source).expect("hosts import");
    assert_eq!(ads.domains, ["ads.example.com", "tracker.example.net"]);
    assert!(ads.suffixes.is_empty());

    let files = BTreeMap::from([(
        "data/category-ads-all".into(),
        b"domain:community.example.org\n".to_vec(),
    )]);
    let bytes = upstream::sites_with_ads(&files, Document::default(), ads, Metadata::default())
        .expect("combined ad catalog");
    let book = Catalog::decode(bytes).expect("decode");
    let dedicated = RuleSet::from_document(book.document("ads-adaway").expect("AdAway category"))
        .expect("AdAway index");
    let all = RuleSet::from_document(
        book.document("category-ads-all")
            .expect("combined category"),
    )
    .expect("combined index");
    assert!(dedicated.matches("ads.example.com"));
    assert!(!dedicated.matches("sub.ads.example.com"));
    assert!(all.matches("ads.example.com"));
    assert!(all.matches("tracker.example.net"));
    assert!(all.matches("sub.community.example.org"));
    assert!(!all.matches("sub.tracker.example.net"));
}

#[test]
fn hosts_import_rejects_remote_mappings_and_bad_or_empty_sources() {
    for source in [
        &b"192.0.2.1 ads.example.com\n"[..],
        &b"127.0.0.1\n"[..],
        &b"127.0.0.1 invalid..example\n"[..],
        &b"# no block rules\n127.0.0.1 localhost\n"[..],
    ] {
        assert!(upstream::adaway_hosts(source).is_err());
    }
    assert!(upstream::adaway_hosts(&[0xff]).is_err());
}

#[test]
fn country_sources_reject_mislabeled_families_and_invalid_identifiers() {
    for (path, data) in [
        ("country/cn/ipv4-aggregated.txt", "2001:db8::/32"),
        ("country/cn/ipv6-aggregated.txt", "192.0.2.0/24"),
        ("country/apple/ipv4-aggregated.txt", "192.0.2.0/24"),
    ] {
        let error = upstream::countries(&BTreeMap::from([(path.into(), data.as_bytes().to_vec())]))
            .err()
            .expect("invalid source");
        assert!(
            !error.to_string().contains("incomplete country"),
            "must reject the source before coverage checks"
        );
    }
}
