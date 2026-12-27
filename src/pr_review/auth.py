"""HMAC binds exact body bytes, timestamp, delivery, method, and request target."""

import asyncio
import hashlib
import hmac
import ipaddress
import re
import time
from collections import defaultdict, deque
from typing import Any

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import Settings


def sign(secret: str, timestamp: str, delivery: str, method: str, target: str, body: bytes) -> str:
    message = f"{timestamp}\n{delivery}\n{method.upper()}\n{target}\n".encode() + body
    return "sha256=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


class AuthenticationMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app, self.settings = app, settings
        self.networks = [ipaddress.ip_network(item) for item in settings.allowed_networks]
        self.requests: dict[str, deque[float]] = defaultdict(deque)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def reject(status: int, detail: str) -> None:
            await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send)

        client_ip = scope.get("client", ("", 0))[0]
        try:
            address = ipaddress.ip_address(client_ip)
        except ValueError:
            await reject(403, "Untrusted peer")
            return
        if not any(address in network for network in self.networks):
            await reject(403, "Peer is not allowlisted")
            return
        # Never trust X-Forwarded-For. Uvicorn is launched with --no-proxy-headers.
        now = time.monotonic()
        if client_ip not in self.requests and len(self.requests) >= 4096:
            expired = [
                ip for ip, times in self.requests.items() if not times or now - times[-1] > 60
            ]
            for ip in expired:
                del self.requests[ip]
            if len(self.requests) >= 4096:
                await reject(429, "Rate limiter at capacity")
                return
        recent = self.requests[client_ip]
        while recent and now - recent[0] > 60:
            recent.popleft()
        if len(recent) >= self.settings.requests_per_minute:
            await reject(429, "Rate limit exceeded")
            return
        recent.append(now)
        if scope["path"] == "/healthz" and scope["method"] == "GET":
            await self.app(scope, receive, send)
            return
        headers: dict[bytes, list[bytes]] = defaultdict(list)
        for name, value in scope["headers"]:
            headers[name.lower()].append(value)
        required = [b"x-agent-timestamp", b"x-github-delivery", b"x-hub-signature-256"]
        if any(len(headers[name]) != 1 for name in required):
            await reject(401, "Missing or ambiguous authentication headers")
            return
        try:
            stamp, delivery, signature = [headers[name][0].decode("ascii") for name in required]
            if not re.fullmatch(r"\d{10}", stamp) or abs(time.time() - int(stamp)) > 300:
                raise ValueError("Expired timestamp")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", delivery):
                raise ValueError("Invalid delivery")
            if not re.fullmatch(r"sha256=[0-9a-f]{64}", signature):
                raise ValueError("Invalid signature")
            length = headers.get(b"content-length", [])
            if len(length) > 1 or (
                length and (int(length[0]) < 0 or int(length[0]) > self.settings.max_body_bytes)
            ):
                await reject(413, "Request body too large")
                return
        except (ValueError, UnicodeError):
            await reject(401, "Invalid or expired authentication")
            return
        body = bytearray()
        more = True
        try:
            async with asyncio.timeout(10):
                while more:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    body.extend(message.get("body", b""))
                    if len(body) > self.settings.max_body_bytes:
                        await reject(413, "Request body too large")
                        return
                    more = message.get("more_body", False)
        except TimeoutError:
            await reject(408, "Request body deadline exceeded")
            return
        try:
            raw_path = scope.get("raw_path", scope["path"].encode()).decode("ascii")
            target = raw_path + (
                "?" + scope["query_string"].decode("ascii") if scope["query_string"] else ""
            )
        except UnicodeError:
            await reject(400, "Request target must use percent encoding")
            return
        # The global key is operator-only. Workflow credentials authenticate
        # exactly one repository; no caller-controlled repository header.
        matched = False
        repository = None
        for repo, secret in [(None, self.settings.shared_secret), *self.settings.repository_secrets.items()]:
            expected = sign(secret, stamp, delivery, scope["method"], target, bytes(body))
            if hmac.compare_digest(signature, expected):
                matched, repository = True, repo
        if not matched:
            await reject(401, "Invalid signature")
            return
        scope.setdefault("state", {})["repository_scope"] = repository
        scope.setdefault("state", {})["delivery"] = delivery
        scope["state"]["body_digest"] = hashlib.sha256(body).hexdigest()
        sent = False

        async def buffered_receive() -> Any:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, buffered_receive, send)
