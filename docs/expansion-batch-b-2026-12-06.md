# Global source expansion batch B: candidates 39–70

This batch accounts for every one of the 32 assigned candidates. The CSV records
30 `ready` sources with read-only live samples and 2 `blocked` access investigations.
Ready means implementation and sampling passed; it does not claim production
registration or ingestion. The root deployment receipt must record those separately.

## Implemented channels and scope

The matching collector bundles use `shared/expansion_batch_b.py`. Research sources
retain full publisher HTML or explicitly declared publisher fulltext feeds. Industrial
sources retain the vendor's CSAF documents or extracted public PDF text. Publication
dates remain null when no reliable publication field is exposed, rather than using
CVE years, download-directory modification timestamps or collection time.

RSS/Atom is available for Aqua Nautilus, Datadog, Elastic, JFrog, Socket, Trail of Bits,
Quarkslab, watchTowr, ReversingLabs, Bosch and WAGO. Research-only filtering is explicit
where feeds mix marketing or products with research. Wiz and Huntress intersect their
feeds with the official research category index. Sonatype combines official advisory
pages with the official security-research feed. HTML catalog discovery covers Orca,
Snyk, ReliaQuest and SEC Consult. No CVE-based cross-publisher suppression is applied.

Specific discoveries:

- Schneider exposes vendor CSAF JSON directly in its public security-notification page.
- CODESYS normal HTML is challenged, but the official
  `api-www.codesys.com/ecosystem/security/latest-codesys-security-advisories/` CMS API
  exposes 123 public advisory entries with authoritative CSAF/PDF links. The CSAF
  hosting domain is explicitly linked in that vendor API, not guessed.
- Recorded Future's AEM `query-index.json` provides a public paginated official
  research catalog. The overseas probe verified 313 research entries and a complete
  public article; local access returning 403 is recorded as a network difference.
- Sysdig normal HTTPS returns 405 locally but works on JP01/JP02. Public article
  extraction was verified on JP01. This source should run overseas.
- Red Canary's official article URLs now redirect to Zscaler. Only the explicitly
  verified new publisher host is allowed; original feed identities are retained.
- WAGO has one entirely empty RSS placeholder. Only such empty placeholders are
  removed; malformed real publications remain errors. WAGO's officially linked
  CERT@VDE advisory host migration is explicitly allowlisted.
- Emerson's publicly downloadable PDFs allow opening with an empty user password
  while enforcing document permissions; `pypdf[crypto]` reads these ordinary public
  documents. Password-required documents remain errors.

## Allocation and runtime bounds

All 32 candidates are overseas publishers. The 29 lightweight ready sources belong
on JP01/JP02, with the root coordinator deciding the final ownership split.
`nccgroup_research` is the sole browser-resource exception: normal fresh Chrome can
read the public site while HTTP receives Azure WAF challenges. It was validated with
an existing Chrome installation on the domestic node. No browser installation,
WebDriver, user profile, exported challenge token or persisted browser cookies are
required. The adapter uses a fresh temporary profile, a 45-second timeout, a 15 MB DOM
limit, a 1 MB diagnostic limit and process-group cleanup. Run browser sources with
concurrency 1; the root coordinator must account for domestic resource ceilings.

Normal sources fetch at most 5 pending publications per run; CODESYS/NCC default to
3. One request per second, six redirects, 15 MB responses, 120-page PDF bounds and
explicit publisher host checks limit upstream and node resource use. Historical
backlogs drain over later runs. ETags activate only after backlog acknowledgement;
known articles are refreshed at most daily to detect publisher revisions.

PDF collectors declare `pypdf>=5,<7`; Emerson declares `pypdf[crypto]>=5,<7`.
All others use requests and BeautifulSoup. The browser adapter uses the existing
Chrome binary directly via a bounded subprocess.

## Failure and access follow-up

ABB and Rockwell have no placeholder source bundles. Their CSV rows record tested
URLs, HTTP/browser outcomes and next steps. ABB's public portal timed out on local
and JP02 paths; Chrome returned HTTP/2 protocol failure; a legacy library URL moved
to sign-in. Rockwell US/AU portals returned 403, including normal independent Chrome.
These results identify access problems in tested paths, not a claim that the vendors
have no public advisories.

## Verification and handoff

- `python -m pytest tests/test_expansion_batch_b.py -q`: 42 passed.
- Targeted Ruff checks and formatting passed for this helper, tests and new wrappers.
- Real read-only samples were fetched for all 30 ready sources; no ingest tokens or
  production state were used. No root deployment was performed by this group.
- `expansion-batch-b-ready-2026-12-06.json` gives an explicit deployable slug list and
  the browser allocation exception.
- Private operational samples/probe receipts are outside Git under
  `/Users/william/seclens-ops/20261206-expansion-b/`. Temporary code-only validation
  directories under `/tmp/seclens-expansion-b-validation` on JP01/domestic contain no
  credentials or delivery state. Existing Caddy/nginx/tflink configurations were not
  touched.
