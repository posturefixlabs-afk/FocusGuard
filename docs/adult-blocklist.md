# FocusGuard adult blocklist

This pinned snapshot provides an initial adult-domain category for FocusGuard. It is a domain-level filter, not a guarantee that all adult material is blocked.

## Included sources

- **BigDargon's adult domain blocking hosts file** — [project](https://github.com/bigdargon/hostsVN), file `extensions/adult/hosts-VN`, commit `3e053eecd575971498d8052301bf05a3cc7b5460`, Git blob `8b50453ed08dbd7845cc12e46b2cc01d0ec4f7ca`, SHA-256 `6383241e2f96d7d450b7878e53a6352e2936759a9887f0f4ead2dc5ea13ee0f4`; MIT; 1,992 valid domains parsed.
- **brijrajparmar27 — pornography** — [project](https://github.com/brijrajparmar27/host-sources), file `Porn/hosts`, commit `4dc4c857ed447462e91ffcddb02fb7670c68d82b`, Git blob `37d429c258d322c85baf706f597e73316eaf3bda`, SHA-256 `cf62eb5440dd85799b410303fe50df6eaf75c499f5605756420707088d56ce9a`; CC BY 4.0 (as declared in StevenBlack's pinned source metadata); 231 valid domains parsed.
- **Clefspeare13 pornhosts** — [project](https://github.com/Clefspeare13/pornhosts), file `extensions/porn/clefspeare13/hosts`, commit `8066d290cd6a2e677e9f1540dc717a7f66a8ddf0`, Git blob `f96f266cc44cbd79d2b0115d4e84a796099ef9d2`, SHA-256 `0af2d8d380778600b3865131eaf1d88f94479e96afabb0ff4d5537afb7923ca1`; MIT (as declared in StevenBlack's pinned source metadata); 20,152 valid domains parsed.
- **Sinfonietta pornography-hosts** — [project](https://github.com/Sinfonietta/hostfiles), file `pornography-hosts`, commit `ebc26a55c012af6ffc6978374de4f633043304c7`, Git blob `b83d482130a432ef9557ee09f789edef460bac39`, SHA-256 `d017cacf564e80382c5bc659b7998f4bc07c32bfa0d0a1d084f99292529203a4`; MIT; 61,163 valid domains parsed.
- **Tiuxo pornography hostlist** — [project](https://github.com/tiuxo/hosts), file `porn`, commit `b950765effd7808e90fda888b23540689ed46766`, Git blob `17ee32bdc572b7217bbe61e753162fe07aba3531`, SHA-256 `2e30d7012de8560ced54c92963a1fc9e8b755c437d691d20fa268e810897399c`; CC BY 4.0; 369 valid domains parsed.

## Explicit exclusion

Sinfonietta's separate `snuff-hosts` source is excluded as requested. It was not merged. The included sources are independently parsed and merged; we do not subtract the excluded list from the aggregate, which could accidentally remove domains also present in an included source.

## Reproducible build and integrity

Run `python tools/build_adult_blocklist.py` from the repository root. The builder downloads each immutable commit URL, enforces a 10 MiB per-source limit, verifies the source SHA-256, parses hosts-format entries, validates domain syntax, deduplicates and sorts domains, then writes `data/adult-domains.txt`. Source commit IDs, Git blob IDs, SHA-256 values, and attribution are recorded in `data/adult-sources.json`.

Generated snapshot: **76,837 unique domains**. Feed SHA-256: `b19388992415b5208b0911bffa6fd09b6b0cb26a0fdf3b6600621bfaa5ba08fb`.

## Attribution and licensing notes

This combined list contains material from the projects identified above. MIT sources are attributed by project and immutable source version. The two CC BY 4.0 sources are identified by creator/project, source URL and version; the transformation consists of parsing hosts entries, validating domains, deduplicating and sorting. The brijrajparmar27 and Clefspeare13 license labels are taken from the pinned StevenBlack `readmeData.json` source metadata; their upstream repositories did not expose a standalone license file in this review. This attribution record is not a substitute for legal advice or an upstream license grant. Recheck upstream licensing before redistributing future revisions.

## Limitations

Upstream feeds can contain stale, misclassified, or repurposed domains. Review false-positive reports and maintain an allowlist. DNS filtering cannot reliably block content on shared platforms by URL or page path, and does not defeat VPNs, proxies, unmanaged encrypted DNS, or unrestricted administrator access.
