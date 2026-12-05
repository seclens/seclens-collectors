"""Public consultation API used by TC260's current official website."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from shared.delivery import load_state
from shared.official_pages import PublicClient, finish, item

SLUG = "tc260_consultations"
BASE = "https://www.tc260.org.cn"
API = BASE + "/tc260-webapp/api/"


def collect(state=None, client=None):
    state = {} if state is None else state
    client = client or PublicClient(state)
    entries = {}
    expected = None
    for page in range(1, 21):
        # Omit wjs=yes: the default includes closed consultations as well.
        response = json.loads(
            client.get(
                API + "projectOpinion/list", params={"pageNum": page, "pageSize": 50}
            )
        )
        if response.get("code") != 200 or not isinstance(response.get("data"), dict):
            raise ValueError("TC260 consultation list rejected the request")
        data = response["data"]
        total = int(data["total"])
        if total < 1 or total > 1000 or (expected is not None and total != expected):
            raise ValueError(
                "TC260 catalog is empty, changed during pagination or exceeds 1000 entries"
            )
        expected = total
        if not isinstance(data.get("rows"), list) or not data["rows"]:
            raise ValueError("TC260 consultation catalog is incomplete")
        for entry in data["rows"]:
            identifier = str(entry["id"])
            if (
                not identifier.isdigit()
                or not str(entry["projectId"]).isdigit()
                or identifier in entries
            ):
                raise ValueError(
                    "TC260 consultation identity or pagination overlap is invalid"
                )
            entries[identifier] = entry
        if len(entries) >= expected:
            break
    if len(entries) != expected:
        raise ValueError("TC260 pagination did not produce the complete public catalog")
    records = []
    for identifier, entry in entries.items():
        project_id = str(entry["projectId"])
        detail = json.loads(
            client.get(
                API + "standard/getProject/" + project_id,
                cache_key=json.dumps(
                    {
                        k: entry.get(k)
                        for k in [
                            "id",
                            "title",
                            "sTime",
                            "eTime",
                            "updateTime",
                            "createTime",
                        ]
                    },
                    sort_keys=True,
                ),
            )
        )
        project = detail.get("data")
        if (
            detail.get("code") != 200
            or not isinstance(project, dict)
            or str(project.get("id")) != project_id
        ):
            raise ValueError("TC260 project detail identity mismatch")
        opinion = project.get("projectOpinion") or {}
        if (
            str(opinion.get("id")) != identifier
            or opinion.get("title") != entry["title"]
        ):
            raise ValueError("TC260 consultation detail does not match its list entry")
        attachments = []
        for field, label in [
            ("zqyjgFile", "征求意见稿"),
            ("zqbzsmFile", "编制说明"),
            ("zqyjhzFile", "意见汇总表"),
        ]:
            file = project.get(field)
            if not file:
                continue
            url = file["filePath"]
            parts = urlsplit(url)
            if (
                parts.scheme != "https"
                or parts.hostname != "www.tc260.org.cn"
                or not parts.path.startswith("/tc260-webapp/repo/file/")
                or ".." in parts.path.split("/")
            ):
                raise ValueError(
                    "TC260 attachment leaves the official public file repository"
                )
            attachments.append(
                {
                    "label": label,
                    "name": file["fileName"],
                    "url": url,
                    "file_id": str(file["id"]),
                    "file_ext": file.get("fileType"),
                }
            )
        fields = {
            "公告标题": entry["title"],
            "标准名称": project.get("recordTitle"),
            "标准计划号": project.get("planNumber"),
            "征求意见开始": opinion.get("sTime"),
            "征求意见截止": opinion.get("eTime"),
        }
        for field, label in [
            ("projectContent", "标准主要内容"),
            ("projectScope", "适用范围"),
            ("projectPurpose", "目的和意义"),
        ]:
            if project.get(field):
                fields[label] = project[field]
        body = "\n\n".join(k + "：" + str(v) for k, v in fields.items() if v)
        body += "\n\n附件：\n" + (
            "\n".join(
                a["label"] + "：" + a["name"] + "\n" + a["url"] for a in attachments
            )
            if attachments
            else "本条公开项目详情未提供附件链接，请以官方原文页面为准。"
        )
        origin = (
            BASE + "/tc260/bzzqyj/bzkdetail.shtml?id=" + project_id + "&type=gjbzjh"
        )
        records.append(
            item(
                SLUG,
                "tc260-opinion:" + identifier,
                origin,
                entry["title"],
                body,
                opinion.get("sTime"),
                scope="issuer_public_consultation_and_project_fields",
                topics=["policy-compliance", "security-standard"],
                extra={
                    "deadline": opinion.get("eTime"),
                    "opinion_id": identifier,
                    "project_id": project_id,
                    "attachments": attachments,
                    "attachment_count": len(attachments),
                    "primary_source": True,
                    "publication_date_basis": "official opinion.sTime; excludes CMS migration timestamps",
                },
            )
        )
    return records


def run():
    state = load_state(SLUG)
    records = collect(state)
    finish(SLUG, records, state)
