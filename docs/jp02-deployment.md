# JP02 collector node

JP02 is `ubuntu@168.138.204.68`, Ubuntu 22.04, two shared vCPUs and about
1 GiB RAM. Use `profiles/jp02.example.json` as the starting profile and
`docs/systemd/seclens-collectors-jp02.{service,timer}` for the bounded worker.
Install only requests, beautifulsoup4 and pyyaml in its virtualenv.

## Existing business services

**Caddy and tflink-vps-storage are active business services. Keep both running
and enabled, together with `/etc/cron.d/tflink-vps-storage-cleanup`.** Do not
change their ports, configuration, credentials or data for collector work.
The host policy is recorded in `/home/ubuntu/seclens-ops/host-policy.json`.

The collector service runs with concurrency 1, a 384 MiB memory ceiling,
256 MiB memory pressure threshold, 128 MiB swap ceiling, 50% of one CPU,
and low CPU/I/O priority. Its writable paths are restricted to its own state
and the two legacy collector directories containing cursors. Browser collectors
are excluded from this node's initial allocation.

## Source allocation

Move `chrome_stable_updates`, `the_hacker_news` and `rsac_podcast` from the
domestic node to JP02. Preserve their original schedules, cursors and cache;
remove them from the domestic enabled list before starting them on JP02.
Keep the other 52 domestic sources and their runtime files intact.

Add `jvn_vulnerability`, `jpcert_alerts`, `debian_security`,
`cert_eu_advisories` and `cisa_advisories` to JP02. The first three require
article text; CERT-EU and CISA explicitly identify RSS summaries as such.
CISA's standalone ICS feed returned HTTP 403 in the deployment probe and is
not included. The five new channels increase the global source count to 60
when ingestion is verified; migration alone does not increase it.

Generate a separate JP02 Collector Token limited to these eight slugs. Keep
the raw token only in the node's mode-0600 `.env`; never copy the domestic
token or commit `.env`, profiles/default.json, cursors or `.state`.
Use the canonical `github.seclens` remote. A verified Git bundle from pushed
origin/main can be used without copying GitHub private keys onto the node.

## Handover and validation

Before cutover, pause the domestic timer, wait for the service to finish,
and back up its profile, scheduler state and runtime files. Transfer only the
three migrated collectors' state. Bootstrap their first JP02 validation run
explicitly, then preserve the normal schedules in subsequent state.
Do not allow both nodes to collect the same slug concurrently.

Validate real fetching without ingest first. Article caches from that probe
can be reused, but must have empty delivery fingerprints and no conditional
ETag/Last-Modified validators until the first successful ingest; otherwise a
304 could skip records that were never submitted.

Verify the first actual run, accepted+duplicates confirmation, checkpoint
creation, scoped-token ingest logs and source health, plus Caddy/tfLink health
and memory. Enable the JP02 timer only after successful first ingestion.

Rollback: stop the JP02 timer and wait for its service, disable JP02 ownership
of the migrated slugs, then restore domestic ownership. Retain all checkpoints
and confirmed database records. Revoke the JP02 token if retiring the node.

## December 5 product expansion

The subsequent [product coverage expansion](source-expansion-2026-12.md) adds
23 sources to this node. The example profile now includes 31 slugs. The eight
sources above describe the initial handover; retain their production schedule
overrides and state when extending the profile and the existing scoped token.
The expansion does not move any additional domestic sources or change this
node's resource ceilings and protected business services.

The [second expansion](source-expansion-wave2-2026-12.md) adds 17 further
public vendor, open-source and Chinese vehicle recall channels. The example
profile now contains 48 sources. Preserve all existing 31 schedules and state;
retain the same bounded service and protected Caddy/tfLink configuration.
