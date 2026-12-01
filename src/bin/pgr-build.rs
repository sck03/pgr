use passgo_rules::{
    Document, Format, Metadata, Origin, RuleSet,
    catalog::{self, Catalog, Group, Kind},
    import, upstream,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .ok_or_else(|| format!("missing {key}").into())
}
fn checked(path: &Path, expected: &str, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit || hex::encode(Sha256::digest(&bytes)) != expected {
        return Err(format!("size/checksum mismatch: {}", path.display()).into());
    }
    Ok(bytes)
}
fn input(
    root: &Path,
    lock: &Value,
    key: &str,
    filename: &str,
    remote: Option<&str>,
    checksum: &str,
) -> Result<(Vec<u8>, Origin)> {
    let source = &lock[key];
    let repo = field(source, "repo")?;
    let revision = field(source, "revision")?;
    let url = match remote {
        Some(p) => format!("https://raw.githubusercontent.com/{repo}/{revision}/{p}"),
        None => format!("https://codeload.github.com/{repo}/tar.gz/{revision}"),
    };
    let bytes = checked(&root.join(filename), checksum, catalog::MAX_CATALOG)?;
    Ok((
        bytes,
        Origin {
            url,
            revision: revision.into(),
            sha256: checksum.into(),
            license: field(source, "license")?.into(),
        },
    ))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 {
        return Err("usage: pgr-build INPUT_DIR SOURCES_LOCK OUTPUT_DIR".into());
    }
    let (root, lock_path, out) = (
        Path::new(&args[1]),
        Path::new(&args[2]),
        Path::new(&args[3]),
    );
    let lock: Value = serde_json::from_slice(&std::fs::read(lock_path)?)?;
    for key in ["sites", "countries", "asn", "cn"] {
        checked(
            &root.join(format!("{key}.LICENSE")),
            field(&lock[key], "license_sha256")?,
            32768,
        )?;
    }
    let (sites, sites_origin) = input(
        root,
        &lock,
        "sites",
        "sites.tar.gz",
        None,
        field(&lock["sites"], "sha256")?,
    )?;
    let (countries, country_origin) = input(
        root,
        &lock,
        "countries",
        "countries.tar.gz",
        None,
        field(&lock["countries"], "sha256")?,
    )?;
    let (cn, cn_origin) = input(
        root,
        &lock,
        "cn",
        "cn.txt",
        Some("accelerated-domains.china.conf"),
        field(&lock["cn"]["files"][0], "sha256")?,
    )?;
    let sites = upstream::sites(
        &upstream::archive(&sites, "data/")?,
        import(&cn, Format::Dnsmasq)?,
        Metadata {
            name: "sites".into(),
            sources: vec![sites_origin, cn_origin],
        },
    )?;
    let mut groups = upstream::countries(&upstream::archive(&countries, "country/")?)?;
    let mut metadata = Metadata {
        name: "ip".into(),
        sources: vec![country_origin],
    };
    for entry in lock["asn"]["files"]
        .as_array()
        .ok_or("missing ASN inputs")?
    {
        let asn = u32::try_from(entry["asn"].as_u64().ok_or("invalid ASN")?)?;
        let name = field(entry, "name")?;
        let (bytes, origin) = input(
            root,
            &lock,
            "asn",
            &format!("as{asn}.json"),
            Some(&format!("as/{asn}/aggregated.json")),
            field(entry, "sha256")?,
        )?;
        metadata.sources.push(origin);
        groups.insert(
            format!("asn-{asn}"),
            Group {
                document: upstream::asn(&bytes, asn)?,
                includes: vec![],
            },
        );
        groups.insert(
            name.into(),
            Group {
                document: Document::default(),
                includes: vec![format!("asn-{asn}")],
            },
        );
    }
    let ip = catalog::compile(Kind::Ip, metadata, groups)?;
    std::fs::create_dir_all(out)?;
    let mut packages = BTreeMap::new();
    let mut checksums = String::new();
    for (name, bytes) in [("sites.pgr", sites), ("ip.pgr", ip)] {
        let book = Catalog::decode(bytes.clone())?;
        let mut counts = BTreeMap::new();
        for category in book.names() {
            let doc = book.document(category)?;
            counts.insert(category.to_string(), doc.len());
            // Validate all categories, including regexes and IPv4/IPv6 ranges.
            RuleSet::from_document(doc)?;
        }
        let hash = hex::encode(Sha256::digest(&bytes));
        checksums.push_str(&format!("{hash}  {name}\n"));
        packages.insert(name,json!({"sha256":hash,"bytes":bytes.len(),"categories":counts.len(),"entries_by_category":counts,"sources":book.metadata().sources}));
        std::fs::write(out.join(name), &bytes)?;
        println!(
            "{name}: {} categories, {} bytes",
            book.names().count(),
            bytes.len()
        );
    }
    std::fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&json!({"schema":1,"format":"PGC1/PGR1","packages":packages}))?,
    )?;
    std::fs::write(out.join("SHA256SUMS"), checksums)?;
    std::fs::copy(lock_path, out.join("sources.lock.json"))?;
    Ok(())
}
