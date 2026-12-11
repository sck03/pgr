use passgo_rules::{
    Document, Format, Metadata, Origin,
    catalog::{self, Group, Kind},
    import, release, upstream,
};
use serde_json::Value;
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
    for key in ["sites", "countries", "asn", "cn", "ads"] {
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
    let (ads, ads_origin) = input(
        root,
        &lock,
        "ads",
        "ads.txt",
        Some("hosts.txt"),
        field(&lock["ads"]["files"][0], "sha256")?,
    )?;
    let sites = upstream::sites_with_ads(
        &upstream::archive(&sites, "data/")?,
        import(&cn, Format::Dnsmasq)?,
        upstream::adaway_hosts(&ads)?,
        Metadata {
            name: "sites".into(),
            sources: vec![sites_origin, cn_origin, ads_origin],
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
        let info = release::inspect(bytes.clone())?;
        checksums.push_str(&format!("{}  {name}\n", info.sha256));
        std::fs::write(out.join(name), &bytes)?;
        println!(
            "{name}: {} categories, {} bytes",
            info.categories,
            bytes.len()
        );
        packages.insert(name, info);
    }
    let (manifest, verification) = release::metadata(&packages)?;
    std::fs::write(out.join("manifest.json"), manifest)?;
    std::fs::write(out.join("verification.json"), verification)?;
    std::fs::write(out.join("SHA256SUMS"), checksums)?;
    std::fs::copy(lock_path, out.join("sources.lock.json"))?;
    Ok(())
}
