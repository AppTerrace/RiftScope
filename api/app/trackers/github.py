"""GitHub Issues client. Always talks to https://api.github.com.

Requests made — none of them has been exercised against the real GitHub API
here; the tests drive this client with a fake sender:

  create   POST /repos/{owner}/{repo}/issues {"title", "body"}
           -> 201 {"number", "html_url", "state"}
  read     GET  /repos/{owner}/{repo}/issues/{number}
           -> 200 {"state": "open" | "closed", "state_reason", "html_url"}
  comment  POST /repos/{owner}/{repo}/issues/{number}/comments {"body"}  -> 201

Authentication: ``Authorization: Bearer <token>`` (a fine-grained or classic
personal access token, or an app installation token, with Issues read/write).
"""

from __future__ import annotations

from app import outbound
from app.trackers.base import CLOSED, OPEN, UNKNOWN, IssueDraft, IssueRef, TrackerError, call

API = "https://api.github.com"
API_VERSION = "2022-11-28"
TITLE_MAX = 256


class GitHubClient:
    provider = "github"
    markup = "markdown"

    def __init__(
        self, *, repo: str, token: str, sender: outbound.HttpSender, timeout: float = 10.0
    ) -> None:
        self.repo = repo  # "owner/name", validated when the connection is saved
        self._sender = sender
        self._timeout = timeout
        self._headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "Content-Type": "application/json",
        }

    def _call(self, method: str, path: str, payload: dict | None, expect: tuple[int, ...]) -> dict:
        return call(
            self._sender,
            self.provider,
            method,
            f"{API}/repos/{self.repo}{path}",
            self._headers,
            payload,
            self._timeout,
            expect=expect,
        )

    @staticmethod
    def _number(key: str) -> int:
        try:
            number = int(key)
        except ValueError as e:
            raise TrackerError(f"github: {key!r} is not an issue number") from e
        if number <= 0:
            raise TrackerError(f"github: {key!r} is not an issue number")
        return number

    def _ref(self, data: dict, fallback_key: str = "") -> IssueRef:
        key = str(data.get("number") or fallback_key)
        raw = str(data.get("state") or "")
        state = CLOSED if raw == "closed" else OPEN if raw == "open" else UNKNOWN
        detail = str(data.get("state_reason") or raw)
        url = str(data.get("html_url") or f"https://github.com/{self.repo}/issues/{key}")
        return IssueRef(key=key, url=url, state=state, state_detail=detail)

    def create_issue(self, draft: IssueDraft) -> IssueRef:
        data = self._call(
            "POST",
            "/issues",
            {"title": " ".join(draft.title.split())[:TITLE_MAX], "body": draft.body},
            (201,),
        )
        if not data.get("number"):
            raise TrackerError("github created the issue but returned no number")
        return self._ref(data)

    def get_issue(self, key: str) -> IssueRef:
        return self._ref(self._call("GET", f"/issues/{self._number(key)}", None, (200,)), key)

    def add_comment(self, key: str, text: str) -> None:
        self._call("POST", f"/issues/{self._number(key)}/comments", {"body": text}, (201,))
