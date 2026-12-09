//! Release facts derived from the same bounded decoder used by consumers.
use crate::{
    Error, Metadata, Origin, Result, RuleSet,
    catalog::{Catalog, Kind, MAX_CATALOG},
};
use ipnet::IpNet;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::Read, path::Path};

#[derive(Debug, Serialize)]
pub struct CategoryStats {
    pub exact: usize,
    pub suffix: usize,
    pub keyword: usize,
    pub regex: usize,
    pub ipv4: usize,
    pub ipv6: usize,
    // Decimal strings preserve exact 128-bit coverage in all JSON consumers.
    pub ipv4_addresses: String,
    pub ipv6_addresses: String,
    pub records_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct PackageInfo {
    pub kind: Kind,
    pub sha256: String,
    pub bytes: usize,
    pub categories: usize,
    pub entries_by_category: BTreeMap<String, usize>,
    pub statistics_by_category: BTreeMap<String, CategoryStats>,
    pub sources: Vec<Origin>,
}

/// Keep runtime metadata small; publish detailed audit facts in a separate asset.
pub fn metadata(packages: &BTreeMap<&str, PackageInfo>) -> Result<(Vec<u8>, Vec<u8>)> {
    let encode = |value: &serde_json::Value| {
        serde_json::to_vec(value).map_err(|_| Error::Invalid("release metadata encoding"))
    };
    let verification = encode(&serde_json::json!({"schema":1,"packages":packages}))?;
    if verification.len() > 8 * 1024 * 1024 {
        return Err(Error::Invalid("release audit exceeds metadata limit"));
    }
    let mut client_packages = BTreeMap::new();
    for (name, info) in packages {
        client_packages.insert(
            *name,
            serde_json::json!({
                "kind":info.kind,"sha256":info.sha256,"bytes":info.bytes,
                "categories":info.categories,"entries_by_category":info.entries_by_category,
                "sources":info.sources,
            }),
        );
    }
    let manifest = encode(&serde_json::json!({
        "schema":1,"format":"PGC1/PGR1","packages":client_packages,
        "verification":{"file":"verification.json","schema":1,
            "sha256":hex::encode(Sha256::digest(&verification)),"bytes":verification.len()},
    }))?;
    if manifest.len() > 1024 * 1024 {
        return Err(Error::Invalid("release manifest exceeds consumer limit"));
    }
    Ok((manifest, verification))
}

pub fn inspect_file(path: &Path) -> Result<PackageInfo> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_CATALOG + 1) as u64)
        .read_to_end(&mut bytes)?;
    inspect(bytes)
}

pub fn inspect(bytes: Vec<u8>) -> Result<PackageInfo> {
    let length = bytes.len();
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let book = Catalog::decode(bytes)?;
    let mut counts = BTreeMap::new();
    let mut statistics = BTreeMap::new();
    for name in book.names() {
        let mut doc = book.document(name)?;
        let (mut ipv4, mut ipv6, mut v4_addresses, mut v6_addresses) = (0, 0, 0u128, 0u128);
        for net in &doc.cidrs {
            if net.prefix_len() == 0 {
                return Err(Error::Invalid("default route in release category"));
            }
            let (count, addresses, bits) = match net {
                IpNet::V4(_) => (&mut ipv4, &mut v4_addresses, 32),
                IpNet::V6(_) => (&mut ipv6, &mut v6_addresses, 128),
            };
            *count += 1;
            *addresses = addresses
                .checked_add(1u128 << (bits - net.prefix_len()))
                .ok_or(Error::Invalid("address coverage overflow"))?;
        }
        // Hash normalized records, independently of container provenance or includes.
        doc.metadata = Metadata::default();
        let records = if doc.is_empty() {
            Vec::new()
        } else {
            doc.compile()?
        };
        let stats = CategoryStats {
            exact: doc.domains.len(),
            suffix: doc.suffixes.len(),
            keyword: doc.keywords.len(),
            regex: doc.regexes.len(),
            ipv4,
            ipv6,
            ipv4_addresses: v4_addresses.to_string(),
            ipv6_addresses: v6_addresses.to_string(),
            records_sha256: hex::encode(Sha256::digest(records)),
        };
        counts.insert(name.to_owned(), doc.len());
        statistics.insert(name.to_owned(), stats);
        RuleSet::from_document(doc)?;
    }
    Ok(PackageInfo {
        kind: book.kind,
        sha256,
        bytes: length,
        categories: counts.len(),
        entries_by_category: counts,
        statistics_by_category: statistics,
        sources: book.metadata().sources.clone(),
    })
}
