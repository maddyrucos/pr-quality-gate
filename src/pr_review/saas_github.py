"""Read-only, per-job GitHub App adapter; no tenant can select token scope."""

import time
from datetime import datetime
from typing import Any

import httpx

from .github import GitHubClient, GitHubError, StaleHeadError
from .saas_queue import ReviewRequest


class ScopedGitHub(GitHubClient):
    """Reuse pinned-content validation, but never the legacy token cache or publication.

    One instance per job. Installation/repository/PR identities came from a
    signed webhook; the API must independently confirm all of them.
    """

    def __init__(
        self, app_id: str, private_key: str, client: httpx.AsyncClient, job: ReviewRequest
    ) -> None:
        super().__init__(app_id, private_key, client)
        self.job = job
        self._scope_token: tuple[str, float] | None = None

    async def _request(
        self,
        method: str,
        path: str,
        token: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        allow_missing: bool = False,
    ) -> Any:
        # Even accidental use of the inherited publication adapter cannot
        # create checks/comments through this client.
        mint = f"/app/installations/{self.job.installation_id}/access_tokens"
        if method != "GET" and not (method == "POST" and path == mint):
            raise GitHubError("Hosted GitHub adapter is read-only")
        return await super()._request(
            method, path, token, params=params, payload=payload, allow_missing=allow_missing
        )

    def _check_repository_name(self, repository: str) -> None:
        if repository != self.job.repository_name:
            raise GitHubError("Repository is outside the job scope")

    async def _verify_installation(self) -> None:
        installation = await self._request(
            "GET", f"/repos/{self.job.repository_name}/installation", self.app_jwt(),
            allow_missing=True,
        )
        if (not isinstance(installation, dict)
                or type(installation.get("id")) is not int
                or installation["id"] != self.job.installation_id
                or installation.get("suspended_at") is not None):
            raise StaleHeadError("Installation is not current or authorized")

    async def _verify_repository(self, token: str) -> None:
        repo = await self._request(
            "GET", f"/repos/{self.job.repository_name}", token, allow_missing=True
        )
        if (not isinstance(repo, dict) or type(repo.get("id")) is not int
                or repo["id"] != self.job.repository_id
                or not isinstance(repo.get("full_name"), str)
                or repo["full_name"].casefold() != self.job.repository_name.casefold()):
            raise StaleHeadError("Repository is not current or authorized")

    def _required_permissions(self) -> dict[str, str]:
        return {"contents": "read", "pull_requests": "read", "issues": "read"}

    async def _token(self, repository: str) -> str:
        self._check_repository_name(repository)
        async with self._auth_lock:
            if self._scope_token and self._scope_token[1] > time.time() + 120:
                return self._scope_token[0]
            await self._verify_installation()
            response = await self._request(
                "POST", f"/app/installations/{self.job.installation_id}/access_tokens",
                self.app_jwt(),
                payload={
                    "repository_ids": [self.job.repository_id],
                    "permissions": self._required_permissions(),
                },
            )
            try:
                token = response["token"]
                expiry = datetime.fromisoformat(response["expires_at"].replace("Z", "+00:00"))
                if (not isinstance(token, str) or not 1 <= len(token) <= 4096
                        or expiry.tzinfo is None or expiry.timestamp() <= time.time() + 120
                        or expiry.timestamp() > time.time() + 7200):
                    raise ValueError("Invalid token")
                permissions = response.get("permissions")
                expected = self._required_permissions()
                if (not isinstance(permissions, dict)
                        or any(permissions.get(name) != level for name, level in expected.items())
                        or any(level != (expected.get(name) or
                                         ("read" if name == "metadata" else None))
                               for name, level in permissions.items())):
                    raise ValueError("Installation token exceeds requested scope")
                repositories = response.get("repositories")
                if repositories is not None and (
                    not isinstance(repositories, list) or len(repositories) != 1
                    or type(repositories[0].get("id")) is not int
                    or repositories[0]["id"] != self.job.repository_id
                ):
                    raise ValueError("Installation token is not repository scoped")
            except (KeyError, ValueError, TypeError, AttributeError, IndexError):
                raise GitHubError("Invalid scoped installation token response") from None
            await self._verify_repository(token)
            self._scope_token = (token, expiry.timestamp())
            return token

    async def _pr(self, repository: str, pr_number: int) -> dict[str, Any]:
        self._check_repository_name(repository)
        if pr_number != self.job.pr_number:
            raise GitHubError("PR is outside the job scope")
        token = await self._token(repository)
        pr = await self._request(
            "GET", f"/repos/{repository}/pulls/{pr_number}", token, allow_missing=True
        )
        try:
            if (type(pr["id"]) is not int or pr["id"] != self.job.pr_id
                    or type(pr["number"]) is not int or pr["number"] != pr_number
                    or type(pr["base"]["repo"]["id"]) is not int
                    or pr["base"]["repo"]["id"] != self.job.repository_id
                    or pr["state"] != "open" or pr["draft"] is not False
                    or pr["base"]["sha"] != self.job.base_sha
                    or pr["head"]["sha"] != self.job.head_sha):
                raise StaleHeadError("PR is not current or authorized")
        except (KeyError, TypeError, IndexError):
            raise StaleHeadError("PR is not current or authorized") from None
        return pr

    async def revalidate(self) -> None:
        """Check current installation, repository and PR before external inference/result."""
        await self._verify_installation()
        token = await self._token(self.job.repository_name)
        await self._verify_repository(token)
        await self._pr(self.job.repository_name, self.job.pr_number)
