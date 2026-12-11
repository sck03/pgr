# PGR 数据集

将开源域名、广告与 IP 数据转换为两个包含分类目录的二进制数据包，由 GitHub Actions 每天更新并发布到 Releases。广告分类与其他域名规则一同收录在 `sites.pgr` 中，不额外增加数据包。

| 文件 | 包含内容 |
| --- | --- |
| **`sites.pgr`** | 域名、服务分类、精确域名／域名后缀／关键词／正则规则，以及上游分类间的引用关系 |
| **`ip.pgr`** | IPv4、IPv6 CIDR 网段；国家／地区分类，以及已收录的 ASN 和服务别名 |

两个文件的名称始终是 **`sites.pgr`** 与 **`ip.pgr`**。日期和版本只用于 Release 标签，文件名不添加日期或版本后缀。不同分类存放在包内，无需为每个服务或地区下载独立文件。

## 下载

- [sites.pgr](https://github.com/sck03/pgr/releases/latest/download/sites.pgr)
- [ip.pgr](https://github.com/sck03/pgr/releases/latest/download/ip.pgr)
- [manifest.json](https://github.com/sck03/pgr/releases/latest/download/manifest.json)：格式版本、文件大小、SHA-256、分类目录、来源版本。
- [verification.json](https://github.com/sck03/pgr/releases/latest/download/verification.json)：由有界读取器解码生成的分类与条目统计、IP 地址覆盖审计数据；其 SHA-256 和大小记录在 `manifest.json` 中。它用于核验与审计，客户端按分类读取数据时不必下载。
- [SHA256SUMS](https://github.com/sck03/pgr/releases/latest/download/SHA256SUMS)：两个数据包的校验值。
- [sources.lock.json](https://github.com/sck03/pgr/releases/latest/download/sources.lock.json)：本次构建全部输入的确定版本。
- [LICENSES.tar.gz](https://github.com/sck03/pgr/releases/latest/download/LICENSES.tar.gz)：数据源的完整许可证与声明。

`latest` 链接方便手动下载。自动更新程序应先通过 [最新 Release API](https://api.github.com/repos/sck03/pgr/releases/latest) 读取一次 `tag_name`，再从该标签对应的 `/releases/download/<tag>/` 地址下载清单和两个数据包。这样可以避免更新发生在两次下载之间时混用版本。先验证两个文件的 SHA-256、格式版本和类别，再同时替换；校验失败时继续使用上一版。

## 引用服务与地区分类

按“文件 + 包内分类名”选择数据。分类名为小写，使用 `manifest.json` 中 `packages[文件名].entries_by_category` 可枚举当前全部分类；不要从文件名猜测类别。

| 需要的数据 | 文件 | 包内分类名 |
| --- | --- | --- |
| 微软域名 | `sites.pgr` | `microsoft` |
| 苹果域名 | `sites.pgr` | `apple` |
| 腾讯域名 | `sites.pgr` | `tencent` |
| WhatsApp 域名 | `sites.pgr` | `whatsapp` |
| OpenAI 域名 | `sites.pgr` | `openai` |
| Instagram（Ins）域名 | `sites.pgr` | `instagram` |
| Google／YouTube 域名 | `sites.pgr` | `google`／`youtube` |
| Telegram 域名 | `sites.pgr` | `telegram` |
| Netflix／Spotify 域名 | `sites.pgr` | `netflix`／`spotify` |
| GitHub／Discord 域名 | `sites.pgr` | `github`／`discord` |
| TikTok／X（Twitter）域名 | `sites.pgr` | `tiktok`／`twitter` |
| 中国相关域名 | `sites.pgr` | `cn` |
| AdAway 广告／跟踪主机名（精确域名） | `sites.pgr` | `ads-adaway` |
| 合并广告分类（社区广告分类 + AdAway） | `sites.pgr` | `category-ads-all` |
| 中国网段 | `ip.pgr` | `cn` |
| 美国网段 | `ip.pgr` | `us` |
| 日本网段 | `ip.pgr` | `jp` |
| 德国网段 | `ip.pgr` | `de` |
| 已收录的微软 ASN 网段 | `ip.pgr` | `microsoft` 或 `asn-8075` |
| 已收录的苹果 ASN 网段 | `ip.pgr` | `apple` 或 `asn-714` |
| 已收录的腾讯 ASN 网段 | `ip.pgr` | `tencent` 或 `asn-45090` |

例如以 JSON 表达调用方的选择参数（这里是读取约定，不是通用客户端配置）：

```json
{"file":"sites.pgr","category":"microsoft"}
```

```json
{"file":"ip.pgr","category":"us"}
```

读取器示例：

```rust,ignore
use passgo_rules::{RuleSet, catalog::Catalog};

let catalog = Catalog::decode(std::fs::read("sites.pgr")?)?;
let rules = RuleSet::from_document(catalog.document("apple")?)?;
assert!(rules.matches("www.apple.com"));
```

将文件换为 `ip.pgr`、分类换为 `us`，即可加载美国 IPv4／IPv6 网段。同名服务在两个包内分别表示域名与已收录的 IP 网段。国家／地区分类不等于服务分类：`sites.pgr/cn` 也不表示所有 `.cn` 域名或所有位于中国的服务。

服务 IP 别名当前仅覆盖表中对应的 ASN，并不包含该企业使用的全部 ASN、共享 CDN、云资源或租用地址。全球网段库也不能保证覆盖所有地址或准确反映用户所在地。域名与 IP 数据按上游信息持续更新，不承诺“全世界所有域名”或“完美分类”。

AdAway 来源是 hosts 主机名清单。`ads-adaway` 将清单中的主机名作为**精确域名**规则：不会自动扩展到子域名，也不会导入 hosts 文件中的 IP 映射或浏览器页面过滤规则。`category-ads-all` 则在上游社区广告分类的基础上包含 `ads-adaway`。这些只是可供客户端选择的数据分类，下载或加载数据包**不会自动启用拦截**；客户端需要自行将所选分类接入过滤策略并决定拦截动作，同时评估误拦风险。

例如，调用方可以选择合并广告分类（这是分类读取参数示例，不是通用客户端配置）：

```json
{"file":"sites.pgr","category":"category-ads-all"}
```

若只需要 AdAway 来源，则将 `category` 设为 `ads-adaway`。

两个包的服务分类数量不同。域名包包含 `whatsapp`、`openai`、`instagram`，并不意味着 IP 包也已有这些同名分类；当前 IP 服务别名只有 `apple`、`microsoft`、`tencent`。共享 CDN 网段不会仅凭服务域名解析结果归入某个服务，以免误匹配其他网站。

## 每日更新

[构建工作流](.github/workflows/daily.yml) 每天 **02:23 UTC／北京时间 10:23** 运行，也支持 Actions 页面手动运行。GitHub 的定时调度可能延迟；公共仓库长时间没有活动时，GitHub 也可能暂停定时工作流，需要维护者重新启用。

每次运行：

1. 固定各来源的提交 ID（包括 AdAway hosts 清单），校验许可证文本和输入哈希，再下载数据。无需维护者自己收集域名或网段。
2. 在受限解析器中读取文本、JSON 和压缩包，不执行上游代码，也不解压文件到文件系统。
3. 去重、合并可等价聚合的 CIDR，反转域名并压缩相邻前缀；普通分类引用不重复展开存储。
4. 验证所有分类，重复构建并比较两个文件，检查必需分类及相对上一版的异常缩减。
5. 先向草稿 Release 上传两个数据包、清单、审计统计、校验值、来源锁文件和许可证声明，全部完成后再公开并设为 latest。

下载、许可证、解析、校验或发布失败时，不覆盖已有公开 Release。历史 Release 可用于回滚。包内自带的 SHA-256 用于检测损坏，并不是独立的数字签名；下载信任仍依赖 GitHub HTTPS 与仓库发布权限。

## 本地构建

需要 Rust（见 `rust-toolchain.toml`）和 Python 3.10+，Python 脚本只使用标准库。

```sh
python3 scripts/fetch.py --out .cache/upstream
cargo run --locked --release --bin pgr-build -- .cache/upstream .cache/upstream/sources.lock.json dist
python3 scripts/verify.py dist
```

添加 `--pinned` 可按仓库的来源锁文件下载并校验固定输入；重现某次 Release 时，将其 `sources.lock.json` 保存为本地文件，并通过 `--lock <文件>` 指定。

```sh
python3 scripts/fetch.py --pinned --lock sources/sources.lock.json --out .cache/upstream
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 -m unittest discover -s scripts -p 'test_*.py'
```

编译器不依赖代理运行时、客户端、系统网络接口或在线查询。数据包文件格式见 [FORMAT.md](FORMAT.md)。磁盘压缩与按需加载有助于减少开销，但实际内存取决于读取器、加载分类和正则索引；本项目不声称相同覆盖范围下必然小于其他格式。

## 来源与许可

转换器使用 [MIT](LICENSE) 许可证。数据来自 `v2fly/domain-list-community`（MIT）、`felixonmars/dnsmasq-china-list`（WTFPL-2.0）、`ipverse/country-ip-blocks` 和 `ipverse/as-ip-blocks`（CC0-1.0），以及 AdAway `AdAway default blocklist` 主机名清单（CC BY 3.0）。再分发 AdAway 数据时须保留适当署名、许可证链接，并说明本项目将 hosts 清单转换为精确域名规则。完整许可文本、署名与再分发要求见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) 和 Release 附带的 `LICENSES.tar.gz`。
