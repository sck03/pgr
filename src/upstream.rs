//! Bounded source import; archive members are read in memory, never extracted to disk.
use super::{
    catalog::{self, Catalog, Group, Kind},
    *,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
};
pub fn archive(bytes: &[u8], component: &str) -> Result<BTreeMap<String, Vec<u8>>> {
    if bytes.len() > catalog::MAX_CATALOG {
        return Err(Error::Invalid("archive too large"));
    }
    let decoder = flate2::read::GzDecoder::new(Cursor::new(bytes));
    let mut archive = tar::Archive::new(decoder.take(64 * 1024 * 1024));
    let mut files = BTreeMap::new();
    let mut total = 0;
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().replace('\\', "/");
        let Some((_, relative)) = path.split_once('/') else {
            continue;
        };
        if relative == "LICENSE" || relative.starts_with(component) {
            if entry.size() > MAX_BYTES as u64 {
                return Err(Error::Invalid("archive member too large"));
            }
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            total += data.len();
            if total > 32 * 1024 * 1024
                || files.len() > 16_384
                || files.insert(relative.to_string(), data).is_some()
            {
                return Err(Error::Invalid("archive limits/duplicate"));
            }
        }
    }
    Ok(files)
}
#[derive(Clone)]
struct Record {
    kind: String,
    value: String,
    attributes: BTreeSet<String>,
}
#[derive(Default)]
struct Raw {
    records: Vec<Record>,
    includes: Vec<(String, Vec<String>)>,
}
fn append(doc: &mut Document, rule: &Record) {
    match rule.kind.as_str() {
        "domain" => doc.suffixes.push(rule.value.clone()),
        "full" => doc.domains.push(rule.value.clone()),
        "keyword" => doc.keywords.push(rule.value.clone()),
        "regexp" => doc.regexes.push(rule.value.clone()),
        _ => unreachable!(),
    }
}
fn resolve(
    name: &str,
    raw: &BTreeMap<String, Raw>,
    active: &mut BTreeSet<String>,
    depth: usize,
) -> Result<Vec<Record>> {
    if depth > 64 || !active.insert(name.into()) {
        return Err(Error::Invalid("source include cycle/depth"));
    }
    let group = raw
        .get(name)
        .ok_or(Error::Invalid("source include missing"))?;
    let mut records = group.records.clone();
    for (dep, filters) in &group.includes {
        for record in resolve(dep, raw, active, depth + 1)? {
            if selected(&record, filters) {
                records.push(record);
            }
            if records.len() > MAX_ENTRIES {
                return Err(Error::Invalid("source expansion limit"));
            }
        }
    }
    active.remove(name);
    Ok(records)
}
fn selected(record: &Record, filters: &[String]) -> bool {
    filters.iter().all(|f| {
        if let Some(exclude) = f.strip_prefix('-') {
            !record.attributes.contains(exclude)
        } else {
            record.attributes.contains(f)
        }
    })
}
pub fn sites(
    files: &BTreeMap<String, Vec<u8>>,
    extra_cn: Document,
    metadata: Metadata,
) -> Result<Vec<u8>> {
    sites_with_ads(files, extra_cn, Document::default(), metadata)
}

/// Imports hosts-format ad domains as exact names and adds them to the
/// compatibility `category-ads-all` category without broadening their scope.
pub fn sites_with_ads(
    files: &BTreeMap<String, Vec<u8>>,
    extra_cn: Document,
    extra_ads: Document,
    metadata: Metadata,
) -> Result<Vec<u8>> {
    let mut raw = BTreeMap::<String, Raw>::new();
    let mut affiliations = Vec::new();
    for (path, bytes) in files {
        let Some(name) = path.strip_prefix("data/") else {
            continue;
        };
        if !catalog::valid_name(name) {
            return Err(Error::Invalid("invalid source category"));
        }
        let group = raw.entry(name.into()).or_default();
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid("source encoding"))?;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut words = line.split_whitespace();
            let value = words.next().expect("nonempty line");
            let (kind, value) = value.split_once(':').unwrap_or(("domain", value));
            let mut attrs = BTreeSet::new();
            let mut affiliated = Vec::new();
            for attribute in words {
                if let Some(a) = attribute.strip_prefix('@') {
                    attrs.insert(a.to_string());
                } else if let Some(a) = attribute.strip_prefix('&') {
                    affiliated.push(a.to_string());
                } else {
                    return Err(Error::Invalid("unsupported source attribute"));
                }
            }
            if kind == "include" {
                group
                    .includes
                    .push((value.into(), attrs.into_iter().collect()));
                continue;
            }
            if !["domain", "full", "keyword", "regexp"].contains(&kind) {
                return Err(Error::Invalid("unsupported source rule"));
            }
            let record = Record {
                kind: kind.into(),
                value: value.into(),
                attributes: attrs,
            };
            for target in affiliated {
                affiliations.push((target, record.clone()));
            }
            group.records.push(record);
        }
    }
    for (name, record) in affiliations {
        raw.entry(name).or_default().records.push(record);
    }
    let mut groups = BTreeMap::new();
    for (name, source) in &raw {
        let mut group = Group::default();
        for record in &source.records {
            append(&mut group.document, record);
        }
        for (dep, filters) in &source.includes {
            if filters.is_empty() {
                group.includes.push(dep.clone());
            } else {
                for record in resolve(dep, &raw, &mut BTreeSet::new(), 0)? {
                    if selected(&record, filters) {
                        append(&mut group.document, &record);
                    }
                }
            }
        }
        groups.insert(name.clone(), group);
        // Preserve upstream attribute categories without flattening ordinary includes.
        let records = resolve(name, &raw, &mut BTreeSet::new(), 0)?;
        let attributes: BTreeSet<_> = records
            .iter()
            .flat_map(|r| r.attributes.iter().cloned())
            .collect();
        for attr in attributes {
            let mut filtered = Group::default();
            for record in &records {
                if record.attributes.contains(&attr) {
                    append(&mut filtered.document, record);
                }
            }
            groups.insert(format!("{name}@{attr}"), filtered);
        }
    }
    let cn = groups.entry("cn".into()).or_default();
    cn.document.suffixes.extend(extra_cn.suffixes);
    cn.document.domains.extend(extra_cn.domains);
    if !extra_ads.is_empty() {
        groups.insert(
            "ads-adaway".into(),
            Group {
                document: extra_ads.clone(),
                includes: vec![],
            },
        );
        groups
            .entry("category-ads-all".into())
            .or_default()
            .includes
            .push("ads-adaway".into());
    }
    let bytes = catalog::compile(Kind::Sites, metadata, groups)?;
    // Validate every source regex during conversion, so selected groups cannot fail later.
    let book = Catalog::decode(bytes.clone())?;
    if !extra_ads.is_empty() {
        let all_ads = RuleSet::from_document(book.document("category-ads-all")?)?;
        if extra_ads
            .domains
            .iter()
            .any(|domain| !all_ads.matches(domain))
        {
            return Err(Error::Invalid("combined ad category omits source domains"));
        }
    }
    for name in book.names() {
        let doc = book.document(name)?;
        if !doc.regexes.is_empty() {
            regex::RegexSetBuilder::new(&doc.regexes)
                .size_limit(2 * 1024 * 1024)
                .dfa_size_limit(256 * 1024)
                .build()
                .map_err(|_| Error::Invalid("upstream regex unsupported"))?;
        }
    }
    Ok(bytes)
}
/// Converts a hosts file into exact-domain rules. Only loopback/unspecified
/// sink addresses are accepted; routing hosts mappings are never imported.
pub fn adaway_hosts(bytes: &[u8]) -> Result<Document> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::Invalid("hosts source too large"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid("hosts source encoding"))?;
    let mut doc = Document::default();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let address = fields
            .next()
            .ok_or(Error::Invalid("invalid hosts source line"))?
            .parse::<IpAddr>()
            .map_err(|_| Error::Invalid("invalid hosts source address"))?;
        if !address.is_loopback() && !address.is_unspecified() {
            return Err(Error::Invalid("non-local hosts mapping"));
        }
        let mut had_hostname = false;
        for host in fields {
            had_hostname = true;
            let host = domain(host)?;
            if matches!(
                host.as_str(),
                "localhost"
                    | "localhost.localdomain"
                    | "broadcasthost"
                    | "ip6-localhost"
                    | "ip6-loopback"
            ) {
                continue;
            }
            doc.domains.push(host);
            if doc.domains.len() > MAX_ENTRIES {
                return Err(Error::Invalid("too many hosts source entries"));
            }
        }
        if !had_hostname {
            return Err(Error::Invalid("hosts source line has no hostname"));
        }
    }
    if doc.domains.is_empty() {
        return Err(Error::Invalid("empty hosts source"));
    }
    doc.normalize()?;
    Ok(doc)
}

pub fn countries(files: &BTreeMap<String, Vec<u8>>) -> Result<BTreeMap<String, Group>> {
    let mut groups = BTreeMap::<String, Group>::new();
    for (path, bytes) in files {
        let parts: Vec<_> = path.split('/').collect();
        if parts.len() != 3
            || parts[0] != "country"
            || !matches!(parts[2], "ipv4-aggregated.txt" | "ipv6-aggregated.txt")
        {
            continue;
        }
        if parts[1].len() != 2 || !parts[1].bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(Error::Invalid("invalid country source name"));
        }
        let doc = import(bytes, Format::Cidr)?;
        let ipv4 = parts[2] == "ipv4-aggregated.txt";
        if doc
            .cidrs
            .iter()
            .any(|net| matches!(net, IpNet::V4(_)) != ipv4)
        {
            return Err(Error::Invalid("country source address family mismatch"));
        }
        groups
            .entry(parts[1].into())
            .or_default()
            .document
            .cidrs
            .extend(doc.cidrs);
    }
    if groups.len() < 200 {
        return Err(Error::Invalid("incomplete country source"));
    }
    Ok(groups)
}
pub fn asn(bytes: &[u8], expected: u32) -> Result<Document> {
    #[derive(Deserialize)]
    struct Asn {
        asn: u32,
        prefixes: Prefixes,
    }
    #[derive(Deserialize)]
    struct Prefixes {
        ipv4: Vec<ipnet::Ipv4Net>,
        ipv6: Vec<ipnet::Ipv6Net>,
    }
    if bytes.len() > MAX_BYTES {
        return Err(Error::Invalid("ASN source too large"));
    }
    let source: Asn =
        serde_json::from_slice(bytes).map_err(|_| Error::Invalid("invalid ASN source"))?;
    if source.asn != expected {
        return Err(Error::Invalid("ASN identity mismatch"));
    }
    let mut doc = Document::default();
    doc.cidrs
        .extend(source.prefixes.ipv4.into_iter().map(IpNet::V4));
    doc.cidrs
        .extend(source.prefixes.ipv6.into_iter().map(IpNet::V6));
    if !doc.is_empty() {
        doc.normalize()?;
    }
    Ok(doc)
}
