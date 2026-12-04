# CNNVD Announcement Collector

Fetches vulnerability announcements from the [China National Vulnerability Database (CNNVD)](https://www.cnnvd.org.cn/frontend/warn) warning section.

## Source

- **Publisher:** National Information Security Vulnerability Database (CNNVD)
- **Homepage:** https://www.cnnvd.org.cn/frontend/warn
- **Content Type:** Vulnerability announcements and warnings
- **Language:** Chinese (zh-CN)
- **Update Frequency:** Multiple times daily

## API access

The CNNVD web API requires an anonymous request signature. The collector
implements the same handshake the public frontend performs:

1. Sign string: `POST + /cnnvdweb<path> + timestamp(ms) + nonce(32 alnum)`.
2. `POST /cnnvdweb/tourist/sign` returns the value used as `X-Sign`.
3. The real request carries `X-Appid`, `X-Timestamp`, `X-Nonce`, `X-Sign`.

The protocol lives in `shared/cnnvd_signing.py`. It is the site's anonymous
browser flow, not a captcha bypass; keep request rates low. Business code
`200` is required for success. Any other code (including `5111`) fails the
run instead of producing an empty batch.

The list response already contains the announcement body. The collector also
calls `vulWarnDetail` to merge `technicalDetail`, `fixes`, `detectionRule`,
and `pocContent` into `content.body_text`.

Collector release: **1.1.0**.

The `.cursor` file is atomically updated only after the SecLens ingest API acknowledges
every submitted bulletin. A failed push therefore never permanently skips an
item.

## Setup

```bash
pip install -r requirements.txt

export SECLENS_URL="https://your-seclens-server.com"
export SECLENS_TOKEN="your-api-token"
```

## Run

```bash
python collector.py
```

## Tests

```bash
python -m pytest tests/test_cnnvd_announcement.py -q
```

## Schedule

Recommended: every 1 hour.

```bash
# crontab
0 * * * * cd /path/to/cnnvd_announcement && python collector.py >> /var/log/cnnvd-announce.log 2>&1
```

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SECLENS_URL` | Yes | - | SecLens server URL |
| `SECLENS_TOKEN` | Yes | - | API token for authentication |
