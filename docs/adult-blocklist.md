# FocusGuard adult blocklist

This pinned snapshot combines the original five sources with two additional adult-domain sources. The CI builder regenerates both the Linux data file and Android APK asset from immutable commit URLs. It is a domain-level filter, not a guarantee that all adult material is blocked.

## Included sources

- **BigDargon's adult domain blocking hosts file** — [project](https://github.com/bigdargon/hostsVN), file `extensions/adult/hosts-VN`, commit `3e053eecd575971498d8052301bf05a3cc7b5460`, Git blob `8b50453ed08dbd7845cc12e46b2cc01d0ec4f7ca`, SHA-256 `6383241e2f96d7d450b7878e53a6352e2936759a9887f0f4ead2dc5ea13ee0f4`; MIT; 1,992 valid domains parsed.
- **brijrajparmar27 — pornography** — [project](https://github.com/brijrajparmar27/host-sources), file `Porn/hosts`, commit `4dc4c857ed447462e91ffcddb02fb7670c68d82b`, Git blob `37d429c258d322c85baf706f597e73316eaf3bda`, SHA-256 `cf62eb5440dd85799b410303fe50df6eaf75c499f5605756420707088d56ce9a`; CC BY 4.0 (as declared in StevenBlack's pinned source metadata); 231 valid domains parsed.
- **Clefspeare13 pornhosts** — [project](https://github.com/Clefspeare13/pornhosts), file `extensions/porn/clefspeare13/hosts`, commit `8066d290cd6a2e677e9f1540dc717a7f66a8ddf0`, Git blob `f96f266cc44cbd79d2b0115d4e84a796099ef9d2`, SHA-256 `0af2d8d380778600b3865131eaf1d88f94479e96afabb0ff4d5537afb7923ca1`; MIT (as declared in StevenBlack's pinned source metadata); 20,151 valid domains parsed.
- **Sinfonietta pornography-hosts** — [project](https://github.com/Sinfonietta/hostfiles), file `pornography-hosts`, commit `ebc26a55c012af6ffc6978374de4f633043304c7`, Git blob `b83d482130a432ef9557ee09f789edef460bac39`, SHA-256 `d017cacf564e80382c5bc659b7998f4bc07c32bfa0d0a1d084f99292529203a4`; MIT; 61,158 valid domains parsed.
- **Tiuxo pornography hostlist** — [project](https://github.com/tiuxo/hosts), file `porn`, commit `b950765effd7808e90fda888b23540689ed46766`, Git blob `17ee32bdc572b7217bbe61e753162fe07aba3531`, SHA-256 `2e30d7012de8560ced54c92963a1fc9e8b755c437d691d20fa268e810897399c`; CC BY 4.0; 369 valid domains parsed.

- **HaGeZi NSFW** — [project](https://github.com/hagezi/dns-blocklists), file `adblock/nsfw.txt`, commit `d4e5583a4777858b70f09827c6739f07d54adb5b`; GPL-3.0; only explicit whole-host `||hostname^` rules are imported. The upstream source is pinned and its license is included with the Android assets.
- **ShadowWhisperer Adult** — [project](https://github.com/ShadowWhisperer/BlockLists), file `Lists/Adult`, commit `6ba8d9bedf45172f3e39e43eb9dcd1a21606258c`; Unlicense/public-domain dedication; plain domain entries are normalized and validated. The upstream license is included with the Android assets.

The builder prints source hashes, parsed counts, total unique count and the generated SHA-256 on each CI run. The two additional source hashes and resulting total are calculated at build time because the manifest intentionally pins the immutable upstream commits rather than a mutable feed URL.

## Explicit exclusion

Sinfonietta's separate `snuff-hosts` source is excluded as requested. It was not merged. The included sources are independently parsed and merged; we do not subtract the excluded list from the aggregate, which could accidentally remove domains also present in an included source.

## Reproducible build and integrity

Run `python tools/build_adult_blocklist.py` from the repository root. The builder downloads each immutable commit URL, enforces a 10 MiB per-source limit, verifies pinned source SHA-256 values where provided, parses hosts/plain-domain entries and explicit Adblock host rules, validates and deduplicates domains, verifies required regression entries such as `xvideos.com`, then writes both `data/adult-domains.txt` and `android/app/src/main/assets/adult-domains.txt`.

The pinned merged snapshot contains **369,783 unique domains**. Its SHA-256 is `043211fb40f2bce6c2c7e8d2cb9f2d1e6415b481a823626d24e2351eba275ad3`. CI regenerates the snapshot and verifies both values.

## Attribution and licensing notes

This combined list contains material from the projects identified above. MIT sources are attributed by project and immutable source version. The two CC BY 4.0 sources are identified by creator/project, source URL and version; the transformation consists of parsing hosts entries, validating domains, deduplicating and sorting. The brijrajparmar27 and Clefspeare13 license labels are taken from the pinned StevenBlack `readmeData.json` source metadata; their upstream repositories did not expose a standalone license file in this review. This attribution record is not a substitute for legal advice or an upstream license grant. Recheck upstream licensing before redistributing future revisions.

## Limitations

Upstream feeds can contain stale, misclassified, or repurposed domains. Review false-positive reports and maintain an allowlist. DNS filtering cannot reliably block content on shared platforms by URL or page path, and does not defeat VPNs, proxies, unmanaged encrypted DNS, or unrestricted administrator access.


## Android packaging

The Android CI job rebuilds the expanded dataset immediately before compiling the APK. The APK therefore includes the original domains plus the HaGeZi and ShadowWhisperer additions, and includes copies of the relevant upstream license texts under `assets/licenses/`.
