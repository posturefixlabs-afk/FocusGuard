# Adult-content blocklist sources and policy

FocusGuard's Android and Linux engines should share the same normalized adult-domain dataset.

## Existing coverage

Keep every valid domain in the current bundled `android/app/src/main/assets/adult-domains.txt` dataset. In particular, retain `xvideos.com`, which is part of the current real-device acceptance test. Never replace the existing list with an upstream feed.

## Additional upstream sources to evaluate and merge

- HaGeZi NSFW: https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/nsfw.txt
- Block List Project porn: https://blocklistproject.github.io/Lists/porn.txt
- ShadowWhisperer Adult: https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Adult
- Bon-Appetit/porn-domains: https://github.com/Bon-Appetit/porn-domains (resolve generated filenames through its meta.json; do not hardcode generated filenames).

These feeds overlap heavily. Normalize and deduplicate before packaging. Preserve source attribution and record source URLs, retrieval date, per-source counts, total unique count, and SHA-256 hashes. Pin a known-good generated snapshot in release artifacts; update it through a deliberate scheduled or manual workflow, not by downloading mutable feeds at app runtime.

## Inclusion and false-positive policy

Include domains whose primary purpose is to publish, distribute, sell, or directly provide pornography or explicit sexual material, including dedicated adult video, image, live-stream, adult-game, sexual-chat, and erotic-roleplay services. Include domains whose primary purpose is to promote or provide access to such services.

Do not block a general-purpose platform in its entirety merely because some users post adult material there. Prefer a dedicated adult subdomain when it can be separated. Do not classify sexual-health education, medical information, news reporting, or non-explicit artistic nudity as pornography solely because nudity may appear. Review ambiguous entries and maintain an allowlist for documented false positives.

## Technical limitations

DNS domain lists block domains and subdomains, not individual URLs, pages, search results, or media files. Shared hosting and general-purpose platforms can create false positives. The Android VPN implementation currently filters IPv4 UDP DNS only; encrypted DNS, IPv6, and other bypass paths require separate enforcement work. A larger list improves coverage but does not close those protocol-level bypasses.

## Licensing

Review and preserve each upstream project's license and attribution requirements before redistributing its data in FocusGuard releases. Bon-Appetit/porn-domains is CC BY-SA 4.0. Do not assume all upstream feeds share one license.
