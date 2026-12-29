import json
from pathlib import Path

import pytest

from shared import cverc_monthly as monthly

ROOT = Path(__file__).resolve().parents[1]
SLUG = "cverc_virus_monthly"
INDEX = "https://www.cverc.org.cn/content/bingdudongtai.htm"
YEAR = "https://www.cverc.org.cn/content/bddt2026.htm"
ISSUE_A = "https://www.cverc.org.cn/yubao/yubao_202611.htm"
ISSUE_B = "https://www.cverc.org.cn/yubao/yubao_202610.htm"
APPENDIX_A = "https://www.cverc.org.cn/yubao/cverc_viruslist_202611.txt"
APPENDIX_B = "https://www.cverc.org.cn/yubao/cverc_viruslist_202610.txt"

YEAR_INDEX_HTML = (
    '<html><body><div class="homelist"><ul>'
    '<li><a href="/content/bddt2026.htm">2026年</a></li>'
    '<li><a href="/content/bddt2021.htm">2021年</a></li>'
    "</ul></div></body></html>"
)

YEAR_PAGE_HTML = (
    '<html><body><div class="homenews"><p class="title">病毒动态</p><ul>'
    '<li><a href="../yubao/yubao_202611.htm">2026年11月流行计算机病毒列表</a>'
    "<label>（2026/12/3）</label></li>\n"
    "<!--<li><a href=\"../yubao/yubao_202606.htm\">2026年6月流行计算机病毒列表</a>"
    "<label>（2026/7/10）</label></li>-->\n"
    '<li><a href="../yubao/yubao_202610.htm">2026年10月流行计算机病毒列表</a>'
    "<label>（2026/11/2）</label></li>"
    "</ul></div></body></html>"
)


def detail(period_title, published, appendix):
    return (
        '<html><body><div id="content"><div id="text"><div id="leftinfo"><div id="info">'
        '<!--内容部分开始-->'
        f'<h2 class="subject">{period_title}'
        f'<p class="publishing-date"><center>发布时间：{published}</center></p></h2>'
        '<p class="label"></p>'
        "<p>国家计算机病毒应急处理中心和计算机病毒防治技术国家工程实验室依托国家计算机病毒协同分析平台捕获发现下列计算机病毒程序。</p>"
        "<p>一是勒索病毒活动增加。“Weaxor”等勒索病毒家族持续活跃，不断利用缺乏安全保障措施的远程接入通道扩散传播。</p>"
        "<p>二是窃密木马病毒攻击活动持续活跃。伪装成流行软件或专业软件安装包的情况仍然在进一步增加。如图1所示。</p>"
        '<p><center><img src="/yubao/202610-tu1.png" width="350" height="320" /></center></p>'
        "<p><center>图1 病毒程序仿冒流行或专业软件图标</center></p>"
        "<p>三是人工智能技术滥用情况进一步加剧。网络犯罪分子借助人工智能技术发动大规模定制化网络渗透攻击。</p>"
        '<p>建议广大个人和企业用户持续加强网络安全意识，可通过国家计算机病毒协同分析平台检索详细信息。</p>'
        f'<p><ul><li><a target="_blank" href="../yubao/cverc_viruslist_{appendix}.txt">'
        '<font color="#0000FF">附录</font></a></li></ul></p>'
        "<!--内容部分结束-->"
        "</div></div></div></div></body></html>"
    )


APPENDIX_TXT = "[MD5]\n" + "a0d70db685c0aa3fd43b1161a5f720cb\n" + "9f7b0c3ac7cf0db22c79bfc62ea7f599\n"


class FakeClient:
    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def get(self, url, hosts, **options):
        self.calls.append(url)
        for key, value in self.mapping.items():
            if key == url:
                return value
        raise AssertionError("Unexpected fetch: " + url)


def mapping():
    return {
        INDEX: YEAR_INDEX_HTML,
        YEAR: YEAR_PAGE_HTML,
        ISSUE_A: detail("2026年11月流行计算机病毒列表及趋势研判", "2026-12-3", "202611"),
        ISSUE_B: detail("2026年10月流行计算机病毒列表及趋势研判", "2026-11-2", "202610"),
        APPENDIX_A: APPENDIX_TXT,
        APPENDIX_B: APPENDIX_TXT,
    }


def test_collects_newest_issues_and_ignores_commented_entries():
    items = monthly.collect(SLUG, {}, FakeClient(mapping()))
    assert [item["source"]["external_id"] for item in items] == [
        "yubao_202611",
        "yubao_202610",
    ]
    first = items[0]
    assert first["source"]["origin_url"] == ISSUE_A
    assert first["content"]["title"] == "2026年11月流行计算机病毒列表及趋势研判"
    assert first["content"]["published_at"] == "2026-12-02T16:00:00+00:00"  # 2026-12-03 00:00 +08
    assert first["content"]["language"] == "zh"
    assert first["topics"] == ["malware-analysis", "security-research"]
    assert "一是勒索病毒活动增加" in first["content"]["body_text"]
    assert "发布时间" not in first["content"]["body_text"]
    assert "附录" not in first["content"]["body_text"]
    assert first["extra"]["content_scope"] == "issuer_monthly_popular_virus_trend_report"
    assert first["extra"]["period"] == "2026-11"
    assert first["extra"]["appendix_url"] == APPENDIX_A
    assert first["extra"]["appendix_format"] == "md5-list"
    assert first["extra"]["appendix_md5_count"] == 2
    second = items[1]
    assert second["content"]["published_at"] == "2026-11-01T16:00:00+00:00"  # 2026-11-02 00:00 +08


def test_already_delivered_issue_is_skipped_and_window_never_widens():
    # Manifest window is 3 issues: 202611, 202610, 202609 for this fixture year.
    pages = mapping()
    pages[YEAR] = YEAR_PAGE_HTML.replace(
        "</ul>",
        '<li><a href="../yubao/yubao_202609.htm">2026年9月流行计算机病毒列表</a>'
        "<label>（2026/10/9）</label></li>"
        '<li><a href="../yubao/yubao_202608.htm">2026年8月流行计算机病毒列表</a>'
        "<label>（2026/9/8）</label></li></ul>",
    )
    pages[ISSUE_A.replace("202611", "202609")] = detail("2026年9月流行计算机病毒列表及趋势研判", "2026-10-9", "202609")
    pages[APPENDIX_A.replace("202611", "202609")] = APPENDIX_TXT
    full = monthly.collect(SLUG, {}, FakeClient(pages))
    assert [i["source"]["external_id"] for i in full] == ["yubao_202611", "yubao_202610", "yubao_202609"]
    state = {"records": {"yubao_202611": "fingerprint"}}
    again = monthly.collect(SLUG, state, FakeClient(pages))
    assert [i["source"]["external_id"] for i in again] == ["yubao_202610", "yubao_202609"]
    state = {"records": {k: "f" for k in ("yubao_202611", "yubao_202610", "yubao_202609")}}
    assert monthly.collect(SLUG, state, FakeClient(pages)) == []


def test_max_entries_bounds_the_bootstrap_window():
    manifest = json.loads((ROOT / "collectors" / SLUG / "manifest.json").read_text())
    assert manifest["collection"]["max_entries"] == 3
    entries = monthly.parse_issue_list(YEAR_PAGE_HTML, YEAR)
    assert len(entries[: manifest["collection"]["max_entries"]]) <= 3


def test_missing_year_page_or_issue_list_fails_closed():
    with pytest.raises(ValueError, match="year pages"):
        monthly.collect(SLUG, {}, FakeClient({INDEX: "<html></html>"}))
    with pytest.raises(ValueError, match="monthly issues"):
        monthly.collect(SLUG, {}, FakeClient({INDEX: YEAR_INDEX_HTML, YEAR: "<html></html>"}))


def test_appendix_without_md5_entries_is_rejected():
    pages = mapping()
    pages[APPENDIX_A] = "not a hash list\n"
    with pytest.raises(ValueError, match="MD5"):
        monthly.collect(SLUG, {}, FakeClient(pages))


def test_cverc_research_window_is_twelve():
    manifest = json.loads(
        (ROOT / "collectors" / "cverc_research" / "manifest.json").read_text()
    )
    assert manifest["collection"]["max_entries"] == 12
    assert "bounded to 12" in (ROOT / "collectors" / "cverc_research" / "README.md").read_text()


def test_new_collector_package_is_complete():
    folder = ROOT / "collectors" / SLUG
    for name in ("collector.py", "manifest.json", "requirements.txt", "config.example.yaml", "README.md"):
        assert (folder / name).is_file(), name
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["slug"] == SLUG
    assert manifest["schedule"] == "43200"
    assert manifest["collection"]["content_scope"] == "issuer_monthly_popular_virus_trend_report"
    assert manifest["ui"]["group_slug"] == "primary_intelligence"


def test_mojibake_page_is_re_decoded_from_latin1_bytes():
    raw = detail("2026年11月流行计算机病毒列表及趋势研判", "2026-12-3", "202611")
    mojibake = raw.encode("utf-8").decode("latin-1")
    parsed = monthly.parse_detail(monthly.decode_text(mojibake))
    assert parsed["title"] == "2026年11月流行计算机病毒列表及趋势研判"
    assert parsed["published"] == "2026-12-03"
    assert "一是勒索病毒活动增加" in parsed["body"]
