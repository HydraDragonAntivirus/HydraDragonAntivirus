# HydraDragon Search Engine (Rust CLI)

Rust, CLI-only port of the Python **HydraDragonAntivirusSearchEngine**
(`antivirus.py`, `post_script.py`, `MLWeb.py`, `splitfile.py`) that now lives
inside the HydraDragonAntivirus repository and uses its **current blacklist /
whitelist data**.

* **BinaryFuse32** (`.xf`) membership filters for the IP and domain lists
  (`hydradragonxorfilter`, tag 32 = ~4.3 bytes/key, one false match in ~4.3 billion).
* **URL machine learning** - the HydraDragon URL model
  (`hydradragon_ml_models/url_trees_compact.json`, 300 LightGBM trees) with the
  exact same 32 features as `train_url_lgbm.py`.
* **No GUI** - one binary, `hdse.exe`.
* Data comes from `hydradragon/website/` (IP lists) and the domain lists in the
  same folder, so the engine always scans the live HydraDragon intelligence.

## Build

```bash
cd hydradragonsearchengine
cargo build --release
# -> target/release/hdse.exe
```

`gxhash` (pulled in by `jdb_xorf`) needs AES intrinsics; `.cargo/config.toml`
in this crate sets `-C target-feature=+aes,+sse2` for you.

## Commands

| Command | What it does |
|---|---|
| `hdse filters` | Build the four BinaryFuse32 filters from the HydraDragon lists |
| `hdse scan` | The deep recursive scan (main command) |
| `hdse classify <url...>` | URL ML score for URLs / domains / IPs |
| `hdse check <ip...>` | Instant blacklist / whitelist answer from the filters |
| `hdse download <url>` | Fetch one payload and record it in URLhaus format |
| `hdse webhooks [--file f]` | Find Telegram/Discord/Slack/Teams webhook API endpoints |
| `hdse js <file>` | Score a JavaScript file with the JS model + static deobfuscation |
| `hdse cloud ping|url|file` | VirusKov cloud API lookup / sample upload |
| `hdse post` | `FilteredBulkReport.csv` + `AbuseIPDB_Report.csv` |
| `hdse split <file>` | Split a huge report into <N> MB parts |

Every command takes `--settings <path>`; without it `./settings/settings.json`
is used.

### `scan`

```bash
hdse scan                                   # full run (MaxThreads from settings)
hdse scan --limit-secs 600 --threads 200    # bounded run
hdse scan --max-seeds 5000 --max-discover 500
hdse scan --no-url-ml                       # disable the URL model
hdse scan --dry-run                         # load + order seeds, no network
```

Options: `--limit-secs`, `--threads`, `--fraction`, `--max-seeds`,
`--max-discover`, `--no-url-ml`, `--dry-run`, `--flush-every`.

Reports (same file names and columns as the Python version) go to
`settings/reports/`: `BulkReport.csv`, `WhitelistReport.csv`,
`PotentiallyUpBulk.csv`, `PotentiallyDownBulk.csv`, `WinErrorBulk.csv` and the
`*_duplicate.csv` variants.

### `filters`

```bash
hdse filters
# [filters] ip_blacklist: 8775917 entries -> settings/filters/ip_blacklist.xf
# [filters] ip_whitelist: 405347 entries -> settings/filters/ip_whitelist.xf
# [filters] domain_blacklist: 9850562 entries ...
# [filters] domain_whitelist: 7430444 entries ...
```

Filter lookup (~10 ns each) is used instead of a Python `set` of millions of
strings, and it is what makes these checks essentially free:

* seeds / discovered IPs on the whitelist filter are never probed or reported,
* discovered IPs on the blacklist filter are reported immediately as known
  malware (`Zeroday: No`) instead of being re-probed,
* discovered domains are answered by the domain filters before the URL model
  has to run,
* URLs on `url_whitelist.xf` skip the URL model entirely.

### Malicious payload collection (abuse.ch URLhaus)

When a probe answers with an executable (`MZ` / `ELF`) or a URL flagged by the
URL model serves a payload, the bytes are downloaded and stored hash-named:

```
samples/<sha256>.<ext>          # exe / elf / zip / rar / 7z / pdf / doc / js / bin
samples/urlhaus_urls.csv        # URLhaus URL dump columns
samples/urlhaus_payloads.csv    # payload metadata + hashes + source IP
```

`urlhaus_urls.csv` uses the URLhaus dump layout:

```
id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
```

`urlhaus_payloads.csv` keeps the hash / file metadata for every stored payload:

```
firstseen,url,urlhaus_link,filename,filesize,filetype,md5_hash,sha256_hash,sha1_hash,source_ip,verdict
```

Disable with `--no-download` (or `"DownloadSamples": false`), cap the size with
`"MaxSampleBytes"`. One-off download:

```bash
hdse download "http://185.220.101.5/payload.bin" --tag exe
```

### JavaScript model + deobfuscation

Script payloads are judged by the HydraDragon **JS model** (`js_trees.bin`, 48
features, threshold 0.90) - the same extractor and tree evaluator the static
engine uses (`openedr_static`). Every script is scored twice: as delivered and
after static deobfuscation (`hydradragonjsdeob`: P.A.C.K.E.R. unpacking,
folding, propagation - nothing is executed). The higher probability wins, so a
packed/obfuscated script cannot hide. A `.js` payload only reaches the URLhaus
payload list when the JS model says malicious.

```bash
hdse js suspicious.js          # raw / deob / best probability + verdict
hdse js suspicious.js --show   # also print the deobfuscated source
```

### Cloud mode (VirusKov)

`api.viruskov.com/api/v1`, the same API the VirusKov web scanner calls:

| Call | Endpoint |
|---|---|
| `hdse cloud ping` | `GET /stats/ping` |
| `hdse cloud url <url>` | `POST /scan/url` `{url, content, content_status}` |
| `hdse cloud file <path>` | `POST /scan/file` `{sha256, filename, size, verdict, source_ip, content_b64}` |

`hdse scan --cloud` (or `"CloudEnabled": true`) uploads every payload it saves
during the scan. The API is optional: a transport error or 5xx disables cloud
calls for the rest of the run instead of slowing the scanner down.

### Webhook / C2 API discovery

Every page is scanned for messaging API endpoints that malware uses for
exfiltration - Telegram bots (`api.telegram.org/bot<token>/...` and bare bot
tokens), Discord webhooks (`discord.com/api/webhooks/...`), Slack
(`hooks.slack.com/services/...`), Teams (`*.webhook.office.com/webhookb2/...`),
Mattermost (`/hooks/<id>`) and any other `.../webhook...` endpoint.

Hits are added as the `Webhook` category, appended to the report comment and
logged to `reports/webhooks.csv`:

```
IP,SourceURL,Type,Value,FirstSeen
```

Terminal output is redacted (`api.telegram.org/bot123456789:AbCdEf...`) so the
token is not spilled on screen while the CSV keeps the full URL.

```bash
hdse webhooks --file suspicious.js
hdse webhooks https://paste.example/raw/abc123
```

### `classify`

```bash
hdse classify "http://paypal-security-update-login.verify-account.xyz/signin"
0.9774  MALICIOUS  http://paypal-security-update-login.verify-account.xyz/signin

hdse classify --file urls.txt --threshold 0.75 --csv
```

## settings.json

The old Python `settings.json` is still valid - every existing key keeps its
meaning. New keys (all optional):

| Key | Default | Meaning |
|---|---|---|
| `InputDir` | `../../hydradragon/website` | Where the HydraDragon IP/domain lists live |
| `FiltersDir` | `filters` | Where `.xf` files are read/written |
| `ReportsDir` | `reports` | Where the CSV reports are written |
| `UrlModelPath` | `../../hydradragon_ml_models/url_trees_compact.json` | URL ML model |
| `UrlWhitelistXf` | `../../hydradragon_ml_models/url_whitelist.xf` | URL whitelist filter |
| `UrlMlThreshold` | `0.5` | Probability above which a URL is malicious |
| `UrlMlEnabled` | `true` | Use the URL model |
| `SkipWhitelistedSeeds` | `true` | Never probe whitelisted IPs |
| `MaxSeeds` | `0` | Cap on loaded seeds (0 = all) |
| `FlushEvery` | `0` | Write reports every N results (0 = at the end) |
| `DomainBlacklistFiles` / `DomainWhitelistFiles` | (built-in list) | Override the domain list files |
| `DownloadSamples` | `true` | Download payloads + write URLhaus CSVs |
| `SamplesDir` | `samples` | Where payloads and `urlhaus_*.csv` go |
| `MaxSampleBytes` | `10485760` | Largest payload that is stored |
| `ReportWebhooks` | `true` | Write webhook hits to `reports/webhooks.csv` |
| `JsModelPath` | `../../hydradragon_ml_models/js_trees.bin` | JS model |
| `JsMlThreshold` | `0.90` | JS malicious threshold (engine value) |
| `CloudEnabled` | `false` | Upload samples / query VirusKov |
| `CloudApiBase` | `https://api.viruskov.com/api/v1` | Cloud API base |

Relative paths are resolved against the directory that holds `settings.json`.

## What changed compared to the Python scanner

Fixed along the way:

1. **Report writing was O(n²)** - every result rewrote the whole CSV. Now
   results accumulate and each bucket is written once per flush (atomic
   temp-file + rename).
2. **IPv6 discovery** - the Python regex only matched IPv4 and had no way to
   build a probe URL for IPv6; both are handled (`http://[2001:db8::1]`).
3. **`processed` flag bug** - a seed skipped because of the time limit was
   marked processed and never retried. Processing happens only after the probe.
4. **Seed duplication** - the same IP in several lists became several queue
   entries with separately counted results. Seeds are merged by IP with the
   category bits combined, so `count` (and the `*_duplicate.csv` bucket) is
   correct.
5. **Whitelist was scanned like everything else** (78k+ probes that can never
   be reported). Whitelist answers come from `ip_whitelist.xf` now.
6. **HTML similarity** was computed with `difflib` but always written as
   `0.00%`. A word-shingle Jaccard similarity against the linking page is now
   filled in.
7. **Memory** - 8.7 M seeds loaded as Python dicts of lists would not fit;
   references are interned and stored inline, so the full HydraDragon list
   loads in seconds (verified: 8 775 917 unique seeds).
8. **`MLWeb.py` (NLTK frequency signatures)** is replaced by the trained URL
   model that HydraDragon already ships - no NLTK download, no `punkt` corpus.
9. **`jdb_xorf` version pin** - the shared `hydradragonxorfilter` crate's
   vendored query mirrors jdb_xorf **0.13.11**; a newer 0.13.x silently
   answered "not present" for keys that were in the filter. Pinned to
   `=0.13.11` in `hydradragonxorfilter/Cargo.toml` (real false-negative bug).

## Layout

```
src/main.rs      clap CLI
src/settings.rs  settings.json (old keys + new keys)
src/seeds.rs     CSV/TXT list loading, interning, seed merging
src/filters.rs   BinaryFuse32 .xf build/load/query
src/iputil.rs    public-IP rules, IPv4/IPv6/URL extraction
src/urlml.rs     32 URL features + LightGBM forest evaluator
src/scan.rs      the scanner (queue, threads, time limit, URL ML)
src/report.rs    report buckets + CSV writer
src/samples.rs   payload download + abuse.ch URLhaus CSV writer
src/webhooks.rs  Telegram/Discord/Slack/Teams webhook discovery
src/jsml.rs      JS model (js_trees.bin) + static deobfuscation
src/cloud.rs     VirusKov cloud API (ping / scan url / upload sample)
src/post.rs      FilteredBulkReport + AbuseIPDB report
src/split.rs     file splitter
```
