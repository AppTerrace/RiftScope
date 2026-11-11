"""Jira client (REST API v2, which Jira Cloud and Jira Data Center both serve).

Requests made — none of them has been exercised against a real Jira here; the
tests drive this client with a fake sender:

  create   POST {base}/rest/api/2/issue
           {"fields": {"project": {"key"}, "summary", "description",
                       "issuetype": {"name"}}}            -> 201 {"key": "SEC-1"}
  read     GET  {base}/rest/api/2/issue/{key}?fields=status
           -> 200 {"fields": {"status": {"name", "statusCategory": {"key"}}}}
           closed  <=>  statusCategory.key == "done"
  comment  POST {base}/rest/api/2/issue/{key}/comment {"body"}   -> 201

Authentication: Basic ``email:api_token`` (Jira Cloud) when an email is
configured, otherwise ``Bearer <token>`` (a Data Center personal access token).
"""

from __future__ import annotations

import base64
from urllib.parse import quote

from app import outbound
from app.trackers.base import CLOSED, OPEN, UNKNOWN, IssueDraft, IssueRef, TrackerError, call

SUMMARY_MAX = 255  # Jira's limit on the summary field


class JiraClient:
    provider = "jira"
    markup = "jira"

    def __init__(
        self,
        *,
        base_url: str,
        project_key: str,
        token: str,
        email: str = "",
        issue_type: str = "Bug",
        sender: outbound.HttpSender,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.project_key = project_key
        self.issue_type = issue_type or "Bug"
        self._sender = sender
        self._timeout = timeout
        if email:
            basic = base64.b64encode(f"{email}:{token}".encode()).decode("ascii")
            authorization = f"Basic {basic}"
        else:
            authorization = f"Bearer {token}"
        self._headers = {
            "Authorization": authorization,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _call(self, method: str, path: str, payload: dict | None, expect: tuple[int, ...]) -> dict:
        return call(
            self._sender,
            self.provider,
            method,
            self.base_url + path,
            self._headers,
            payload,
            self._timeout,
            expect=expect,
        )

    def browse_url(self, key: str) -> str:
        return f"{self.base_url}/browse/{quote(key, safe='')}"

    def create_issue(self, draft: IssueDraft) -> IssueRef:
        data = self._call(
            "POST",
            "/rest/api/2/issue",
            {
                "fields": {
                    "project": {"key": self.project_key},
                    "summary": " ".join(draft.title.split())[:SUMMARY_MAX],
                    "description": draft.body,
                    "issuetype": {"name": self.issue_type},
                }
            },
            (201,),
        )
        key = str(data.get("key") or "")
        if not key:
            raise TrackerError("jira created the issue but returned no key")
        return IssueRef(key=key, url=self.browse_url(key), state=OPEN)

    def get_issue(self, key: str) -> IssueRef:
        data = self._call(
            "GET", f"/rest/api/2/issue/{quote(key, safe='')}?fields=status", None, (200,)
        )
        status = (data.get("fields") or {}).get("status") or {}
        category = str((status.get("statusCategory") or {}).get("key") or "")
        if category == "done":
            state = CLOSED
        elif category:
            state = OPEN
        else:
            state = UNKNOWN
        return IssueRef(
            key=key,
            url=self.browse_url(key),
            state=state,
            state_detail=str(status.get("name") or ""),
        )

    def add_comment(self, key: str, text: str) -> None:
        self._call(
            "POST", f"/rest/api/2/issue/{quote(key, safe='')}/comment", {"body": text}, (201,)
        )
