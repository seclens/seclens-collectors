# OPPO official vulnerability notice catalog

Official page: https://security.oppo.com/cn/notice

Default scheduled collection reads only public first-page CVE vulnerability notice metadata through ordinary anonymous browser navigation: exact title, publisher date, original detail URL and original publisher teaser. `content_scope=official_public_advisory_catalog_metadata`, `detail_fetched=false`. Body text explicitly identifies catalog information and links to the original article. There are no detail requests or monthly patch API calls in this default path. Dates use the Chinese publisher timezone; original notice identifiers remain stable.

Two independent full read-only runs under the production EnvironmentFile/user/cwd passed with two actual CVE notices each. Chrome and websocket-client are required. An owned browser process group/disposable profile is cleaned on success and failure, with a 90-second browser bound and 420-second source timeout. No failed collection or partial ingest acknowledgement advances durable state.

Monthly patch and full-text coverage are **not restored**. The explicit monthly diagnostic still rejects empty HTTP 200 bodies, spaces reads by five seconds and permits only three empty-body reads with 5/15-second waits. It is not part of scheduled catalog collection. Manual original article: https://security.oppo.com/cn/noticeDetail?notice_only_key=20261786950432017 .
