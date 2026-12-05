# Production collector optimization (2026-12-05)

Domestic requests for AWS and Fortinet timed out while JP02 returned valid RSS (26/50 entries). Move these two slugs from the domestic enabled allocation to JP02: domestic 50, JP02 62, total 112. Preserve AWS's legacy cursor and Fortinet's acknowledged fingerprints. AWS stores its migrated cursor under `.state` through the optional repository-relative state-path setting; no additional service write permissions are needed. Fortinet 1.0.1 retains feed body text with explicit feed_summary scope. Clear only destination ETag/Last-Modified validators for this schema refresh; preserve every delivered fingerprint.

Both profiles opt into `failure_backoff: {enabled: true, after_failures: 3, max_minutes: 360}`. The first two failures keep the normal schedule. The third failure waits 2x the base interval, then 4x, bounded by the larger of the source base interval and the configured ceiling. Procurement schedule overrides use `failure_backoff_max_minutes: 1440`. A successful run clears the counter and backoff and resumes the normal deterministic anchor schedule. Failed status and last error remain visible during cooldown. No source is disabled to improve the health count.

Existing failing sources can be seeded with the same retry-delay calculation during deployment, after real parser probes. Healthy sources and the intermittently failing but currently recovered Chaitin source retain normal scheduling. Long-blocked sources continue a visible low-frequency recovery probe. Tencent/FreeBuf can return HTTP 200 challenge pages; parse target data before claiming recovery.

CCGP's shared request helper now immediately propagates permanent HTTP rejections such as 403. Previously a non-retryable HTTPError was caught by the general exception handler and retried anyway. Transient network errors, 429 and selected 5xx retain bounded retries.

AWS requires accepted+duplicates to equal submitted count before advancing an atomically written cursor. Chaitin retains confirmed delivery fingerprints and skips unchanged data, replacing its former whole-list repost on every run. No new publisher credentials, browser or challenge solving is introduced.

## Cutover and rollback

Stop both timers, wait for in-flight collectors, and separately back up each host's .env, profiles, .state, legacy cursors and code. Do not transfer .env or raw tokens. Transfer only the two source runtime files, with file-member and SHA checks. Remove migrated sources from the domestic profile before enabling JP02. Scope collector token 5 to JP02's 62 enabled slugs and token 4 to the domestic 50; leave unrelated tokens unchanged. Both nodes use the pushed canonical commit and verified Git bundle. Caddy, tfLink, upload cleanup, their configuration and all existing resource limits stay intact.

Validate real no-ingest payloads in an isolated candidate tree, then run actual systemd tasks and verify complete acknowledgements, heartbeat, checkpoints and protected business health. Preserve all confirmed state on rollback: pause both timers, restore each previous commit/profile/token allocation, move the newest migrated cursor/fingerprints back to the domestic node before reenabling there, and avoid overlapping source ownership. Restore normal next-due times if reverting backoff; do not revert accepted data or replace fresh checkpoints with stale backups.
