#!/usr/bin/env python3
"""Zero-downtime GitHub release publisher with secondary-rate-limit pacing.

    GH_TOKEN=... python3 build/publish_release.py \
        --repo Arman2122/IR-Geo-DB \
        --tag v2026.12.09 \
        --notes-file NOTES.md \
        --target "$GITHUB_SHA" \
        --clean-stale-drafts \
        release-assets/* ir-geo-db-v2026.12.09.zip

Why this is not `gh release create`:
  1. `gh` uploads assets concurrently as fast as the socket allows. With 211
     assets, it crosses GitHub's 900-point/minute REST secondary rate limit
     (5 points per POST = 180 uploads/minute) after ~30 seconds and aborts on
     the first HTTP 403 without respecting `Retry-After` or `x-ratelimit-reset`.
  2. An interrupted `POST` to `uploads.github.com` can leave an incomplete
     `state="starter"` asset on the release, causing naive retries to fail with
     HTTP 422 (`already_exists`).
  3. GitHub attaches a `sha256:...` digest to every uploaded asset; checking it
     lets a retried draft or a same-day rebuild skip unchanged files instead of
     re-uploading 200+ assets.

Standard library only.
"""

from __future__ import annotations

import argparse
import collections
import email.utils
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
from typing import Callable, NamedTuple

USER_AGENT = "IR-Geo-DB/1.0 (+https://github.com/Arman2122/IR-Geo-DB)"
API_BASE = "https://api.github.com"
API_VERSION = "2022-11-28"

API_TIMEOUT = 120.0
UPLOAD_TIMEOUT = 300.0

# GitHub's REST secondary rate limits cap a single token at 900 points/minute
# (GET = 1, POST/PATCH/PUT/DELETE = 5 -> 180 mutations/minute) and recommend
# serial requests at <= 80 content-generating calls/minute. Staying at <= 72
# mutations/minute with >= 0.85s start-to-start spacing finishes 211 assets in
# ~3 minutes while leaving > 50% headroom under every documented threshold.
MIN_MUTATION_INTERVAL = 0.85
MAX_MUTATIONS_PER_MINUTE = 72
MAX_POINTS_PER_MINUTE = 450
RATE_WINDOW_SECONDS = 60.5

MAX_RATE_LIMIT_RETRIES = 5
MAX_TRANSIENT_RETRIES = 5
MAX_UPLOAD_RECONCILE_ATTEMPTS = 4
SECONDARY_BACKOFF_BASE = 65.0

_NEXT_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"')

_CONTENT_TYPES = {
    ".conf": "text/plain; charset=utf-8",
    ".json": "application/json",
    ".list": "text/plain; charset=utf-8",
    ".rpz": "text/plain; charset=utf-8",
    ".rsc": "text/plain; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".yaml": "text/yaml; charset=utf-8",
    ".yml": "text/yaml; charset=utf-8",
    ".zip": "application/zip",
}


class LocalAsset(NamedTuple):
    name: str
    path: str
    size: int
    sha256: str
    content_type: str

    @property
    def digest(self) -> str:
        return f"sha256:{self.sha256}"


class APIResponse(NamedTuple):
    status: int
    headers: dict[str, str]   # lower-cased header names
    body: bytes

    def json(self):
        if not self.body:
            return None
        return json.loads(self.body.decode("utf-8"))


class TransportError(Exception):
    """Socket, TLS, EOF, or transfer-deadline failure before a full response."""


class PublishError(Exception):
    """Unrecoverable GitHub API, integrity, or argument failure."""

    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status
        self.detail = message


# ------------------------------------------------------------ local assets


def content_type_for(filename: str) -> str:
    if filename == "SHA256SUMS":
        return "text/plain; charset=utf-8"
    _, ext = os.path.splitext(filename.lower())
    return _CONTENT_TYPES.get(ext, "application/octet-stream")


def prepare_assets(paths: list[str]) -> list[LocalAsset]:
    """Hash and size every local asset upfront; reject duplicates or non-files."""
    if not paths:
        raise PublishError(0, "no release assets specified")
    seen: dict[str, str] = {}
    assets: list[LocalAsset] = []
    for raw_path in paths:
        if not os.path.isfile(raw_path):
            raise PublishError(0, f"asset does not exist or is not a file: {raw_path}")
        name = os.path.basename(raw_path)
        if not name:
            raise PublishError(0, f"invalid asset path: {raw_path}")
        if name in seen:
            raise PublishError(
                0, f"duplicate asset basename {name!r}: {seen[name]} and {raw_path}")
        seen[name] = raw_path

        h = hashlib.sha256()
        size = 0
        with open(raw_path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
        assets.append(LocalAsset(
            name=name,
            path=raw_path,
            size=size,
            sha256=h.hexdigest(),
            content_type=content_type_for(name),
        ))
    assets.sort(key=lambda a: a.name)
    return assets


# ------------------------------------------------------------ rate pacing


def _is_mutation(method: str) -> bool:
    return method.upper() not in ("GET", "HEAD", "OPTIONS")


class RateLimiter:
    """Serial sliding-window limiter for GitHub's REST secondary rate limits."""

    def __init__(
        self,
        *,
        min_mutation_interval: float = MIN_MUTATION_INTERVAL,
        max_mutations_per_minute: int = MAX_MUTATIONS_PER_MINUTE,
        max_points_per_minute: int = MAX_POINTS_PER_MINUTE,
        window_seconds: float = RATE_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if max_points_per_minute < 5:
            raise ValueError("max_points_per_minute must allow at least one 5-point mutation")
        if max_mutations_per_minute < 1:
            raise ValueError("max_mutations_per_minute must be >= 1")
        self.min_mutation_interval = min_mutation_interval
        self.max_mutations_per_minute = max_mutations_per_minute
        self.max_points_per_minute = max_points_per_minute
        self.window_seconds = window_seconds
        self._clock = clock
        self._sleep = sleep
        self._history: collections.deque[tuple[float, int, bool]] = collections.deque()
        self._last_mutation_at: float | None = None

    def acquire(self, method: str) -> None:
        mut = _is_mutation(method)
        cost = 5 if mut else 1

        while True:
            now = self._clock()
            cutoff = now - self.window_seconds
            while self._history and self._history[0][0] <= cutoff:
                self._history.popleft()

            wait = 0.0
            if mut and self._last_mutation_at is not None:
                wait = max(wait, (self._last_mutation_at + self.min_mutation_interval) - now)

            if mut:
                mut_times = [ts for ts, _, is_mut in self._history if is_mut]
                if len(mut_times) >= self.max_mutations_per_minute:
                    pivot = mut_times[len(mut_times) - self.max_mutations_per_minute]
                    wait = max(wait, (pivot + self.window_seconds) - now)

            points = sum(pts for _, pts, _ in self._history)
            if points + cost > self.max_points_per_minute:
                need = (points + cost) - self.max_points_per_minute
                freed = 0
                for ts, pts, _ in self._history:
                    freed += pts
                    if freed >= need:
                        wait = max(wait, (ts + self.window_seconds) - now)
                        break

            if wait > 1e-6:
                self._sleep(wait)
                continue

            self._history.append((now, cost, mut))
            if mut:
                self._last_mutation_at = now
            return


# --------------------------------------------------------------- HTTP/TLS


def _read_body(resp: http.client.HTTPResponse, deadline: float,
               chunk_size: int = 65536) -> bytes:
    """Read a response body under a hard total-transfer deadline."""
    chunks: list[bytes] = []
    while True:
        chunk = resp.read(chunk_size)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        if time.monotonic() > deadline:
            raise TimeoutError("response transfer deadline exceeded")


class HTTPSClient:
    """Persistent keep-alive HTTPS pool so 200+ uploads reuse one TLS session."""

    def __init__(self) -> None:
        self._ctx = ssl.create_default_context()
        self._pool: dict[tuple[str, int], http.client.HTTPSConnection] = {}

    def close(self) -> None:
        while self._pool:
            _, conn = self._pool.popitem()
            try:
                conn.close()
            except OSError:
                pass

    def __enter__(self) -> HTTPSClient:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _drop(self, key: tuple[str, int]) -> None:
        conn = self._pool.pop(key, None)
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body=None,
        timeout: float = API_TIMEOUT,
    ) -> APIResponse:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise PublishError(0, f"refusing non-HTTPS URL: {url}")
        port = parts.port or 443
        key = (parts.hostname, port)
        target = parts.path or "/"
        if parts.query:
            target = f"{target}?{parts.query}"

        conn = self._pool.get(key)
        if conn is None:
            conn = http.client.HTTPSConnection(
                parts.hostname, port, timeout=timeout, context=self._ctx)
            self._pool[key] = conn
        else:
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)

        deadline = time.monotonic() + timeout
        try:
            conn.request(method, target, body=body, headers=headers)
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            raw = _read_body(resp, deadline)
        except (http.client.HTTPException, OSError, TimeoutError) as exc:
            self._drop(key)
            raise TransportError(str(exc) or type(exc).__name__) from exc

        if hdrs.get("connection", "").lower() == "close" or resp.will_close:
            self._drop(key)
        return APIResponse(resp.status, hdrs, raw)


# --------------------------------------------------------- GitHub REST API


def _error_summary(resp: APIResponse) -> str:
    if not resp.body:
        return f"empty body (status {resp.status})"
    text = resp.body.decode("utf-8", errors="replace").strip()
    try:
        data = json.loads(text)
    except ValueError:
        return text[:300]
    if isinstance(data, dict):
        msg = str(data.get("message") or text[:200])
        errors = data.get("errors")
        if errors:
            return f"{msg} ({json.dumps(errors, separators=(',', ':'))[:200]})"
        return msg
    return text[:300]


def _is_already_exists_422(resp: APIResponse) -> bool:
    if resp.status != 422 or not resp.body:
        return False
    try:
        data = resp.json()
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    for err in data.get("errors") or ():
        if isinstance(err, dict) and err.get("code") == "already_exists":
            return True
    return False


def _rate_limit_delay(resp: APIResponse, attempt: int, now_epoch: float) -> float | None:
    """Seconds to wait if `resp` is a primary or secondary rate limit, else None.

    A permission 403 ("Resource not accessible by integration") must fail right
    away rather than sleeping for minutes, so 403 is retried only when headers
    or the body explicitly indicate rate limiting / abuse detection.
    """
    if resp.status not in (403, 429):
        return None
    hdrs = resp.headers
    retry_after = hdrs.get("retry-after")
    rem_zero = hdrs.get("x-ratelimit-remaining") == "0"
    if resp.status == 403 and retry_after is None and not rem_zero:
        low = resp.body.decode("utf-8", errors="replace").lower()
        if not any(k in low for k in ("secondary rate limit", "rate limit", "abuse detection")):
            return None

    if retry_after is not None:
        retry_after = retry_after.strip()
        try:
            return max(1.0, float(retry_after)) + 1.0
        except ValueError:
            try:
                dt = email.utils.parsedate_to_datetime(retry_after)
                return max(1.0, dt.timestamp() - now_epoch) + 1.0
            except (TypeError, ValueError):
                pass

    if rem_zero and "x-ratelimit-reset" in hdrs:
        try:
            reset_at = float(hdrs["x-ratelimit-reset"])
            return min(900.0, max(1.0, reset_at - now_epoch) + 1.0)
        except ValueError:
            pass

    # GitHub's secondary-rate-limit guidance when no Retry-After header is sent:
    # wait at least 60 seconds, then back off exponentially on repeat hits.
    return SECONDARY_BACKOFF_BASE * (2 ** attempt)


def _next_link(headers: dict[str, str]) -> str | None:
    link = headers.get("link")
    if not link:
        return None
    m = _NEXT_LINK_RE.search(link)
    return m.group(1) if m else None


def _asset_matches(remote: dict, local: LocalAsset) -> bool:
    """True only when an existing remote asset is complete and SHA-256 identical."""
    if remote.get("name") != local.name:
        return False
    if remote.get("state") != "uploaded":
        return False
    if remote.get("size") != local.size:
        return False
    digest = remote.get("digest")
    return isinstance(digest, str) and digest.lower() == local.digest.lower()


def _verify_uploaded_asset(remote: dict, local: LocalAsset) -> None:
    """Validate a freshly uploaded or final remote asset record."""
    if not isinstance(remote, dict):
        raise PublishError(0, f"upload of {local.name} returned non-object response")
    if remote.get("name") != local.name:
        raise PublishError(
            0, f"asset name mismatch: expected {local.name!r}, got {remote.get('name')!r}")
    if remote.get("state") != "uploaded":
        raise PublishError(
            0, f"asset {local.name} in state {remote.get('state')!r}, expected 'uploaded'")
    if remote.get("size") != local.size:
        raise PublishError(
            0, f"asset {local.name} size {remote.get('size')} != local {local.size}")
    digest = remote.get("digest")
    if isinstance(digest, str) and digest and digest.lower() != local.digest.lower():
        raise PublishError(
            0, f"asset {local.name} digest {digest} != local {local.digest}")


class GitHubClient:
    """Rate-paced, retrying wrapper around GitHub's Releases REST API."""

    def __init__(
        self,
        token: str,
        *,
        transport=None,
        limiter: RateLimiter | None = None,
        api_base: str = API_BASE,
        wall_clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        log: Callable[[str], None] = print,
    ):
        if not token or not token.strip():
            raise PublishError(0, "missing GitHub token (set GH_TOKEN or GITHUB_TOKEN)")
        self._token = token.strip()
        self._owns_transport = transport is None
        self._transport = transport if transport is not None else HTTPSClient()
        self.limiter = limiter if limiter is not None else RateLimiter(sleep=sleep)
        self.api_base = api_base.rstrip("/")
        self._wall_clock = wall_clock
        self._sleep = sleep
        self._log = log

    def close(self) -> None:
        if self._owns_transport and hasattr(self._transport, "close"):
            self._transport.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _base_headers(self, url: str, original_host: str | None = None) -> dict[str, str]:
        host = urllib.parse.urlsplit(url).hostname
        hdrs = {
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": API_VERSION,
        }
        if original_host is None or host == original_host:
            hdrs["Authorization"] = f"Bearer {self._token}"
        return hdrs

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict | None = None,
        body_path: str | None = None,
        body_size: int | None = None,
        timeout: float = API_TIMEOUT,
        expected: tuple[int, ...] = (200,),
        retry_server_errors: bool = True,
    ) -> APIResponse:
        payload_bytes: bytes | None = None
        extra_headers = dict(headers or {})
        if json_body is not None:
            payload_bytes = json.dumps(json_body).encode("utf-8")
            extra_headers["Content-Type"] = "application/json; charset=utf-8"
            extra_headers["Content-Length"] = str(len(payload_bytes))

        origin_host = urllib.parse.urlsplit(url).hostname
        cur_url = url
        rl_attempt = 0
        net_attempt = 0
        redirects = 0

        while True:
            self.limiter.acquire(method)
            req_headers = {**self._base_headers(cur_url, origin_host), **extra_headers}

            try:
                if body_path is not None:
                    assert body_size is not None
                    if body_size == 0:
                        resp = self._transport.request(
                            method, cur_url, req_headers, body=b"", timeout=timeout)
                    else:
                        with open(body_path, "rb") as fh:
                            resp = self._transport.request(
                                method, cur_url, req_headers, body=fh, timeout=timeout)
                else:
                    resp = self._transport.request(
                        method, cur_url, req_headers, body=payload_bytes, timeout=timeout)
            except TransportError as exc:
                if not retry_server_errors or net_attempt >= MAX_TRANSIENT_RETRIES:
                    raise
                delay = 2.0 * (2 ** net_attempt)
                net_attempt += 1
                self._log(f"  transient transport error on {method} {cur_url}: "
                          f"{exc}; retrying in {delay:.0f}s "
                          f"({net_attempt}/{MAX_TRANSIENT_RETRIES})")
                self._sleep(delay)
                continue

            if (resp.status in (301, 302, 307, 308)
                    and method in ("GET", "HEAD")
                    and "location" in resp.headers
                    and redirects < 3):
                cur_url = urllib.parse.urljoin(cur_url, resp.headers["location"])
                redirects += 1
                continue

            rl_wait = _rate_limit_delay(resp, rl_attempt, self._wall_clock())
            if rl_wait is not None:
                if rl_attempt >= MAX_RATE_LIMIT_RETRIES:
                    raise PublishError(
                        resp.status,
                        f"rate limit persisted after {MAX_RATE_LIMIT_RETRIES} retries: "
                        f"{_error_summary(resp)}",
                    )
                rl_attempt += 1
                self._log(f"  HTTP {resp.status} rate limit on {method} {cur_url}; "
                          f"backing off {rl_wait:.0f}s "
                          f"({rl_attempt}/{MAX_RATE_LIMIT_RETRIES})")
                self._sleep(rl_wait)
                continue

            if (resp.status in (500, 502, 503, 504)
                    and retry_server_errors
                    and net_attempt < MAX_TRANSIENT_RETRIES):
                delay = 2.0 * (2 ** net_attempt)
                net_attempt += 1
                self._log(f"  HTTP {resp.status} on {method} {cur_url}; "
                          f"retrying in {delay:.0f}s "
                          f"({net_attempt}/{MAX_TRANSIENT_RETRIES})")
                self._sleep(delay)
                continue

            if resp.status in expected:
                return resp
            raise PublishError(resp.status, _error_summary(resp))

    def list_paginated(self, url: str, *, max_pages: int = 20,
                       must_complete: bool = True) -> list[dict]:
        items: list[dict] = []
        next_url: str | None = url
        pages = 0
        while next_url is not None:
            if pages >= max_pages:
                if must_complete:
                    raise PublishError(
                        0, f"pagination exceeded {max_pages} pages on {url}")
                break
            resp = self.request("GET", next_url, expected=(200,))
            page = resp.json()
            if not isinstance(page, list):
                raise PublishError(0, f"expected JSON list from {next_url}")
            items.extend(page)
            next_url = _next_link(resp.headers)
            pages += 1
        return items

    # ---------------------------------------------------- release operations

    def list_releases(self, repo: str, max_pages: int = 5) -> list[dict]:
        url = f"{self.api_base}/repos/{repo}/releases?per_page=100"
        return self.list_paginated(url, max_pages=max_pages, must_complete=False)

    def get_release_by_tag(self, repo: str, tag: str) -> dict | None:
        quoted = urllib.parse.quote(tag, safe="")
        url = f"{self.api_base}/repos/{repo}/releases/tags/{quoted}"
        resp = self.request("GET", url, expected=(200, 404))
        if resp.status == 404:
            return None
        data = resp.json()
        if not isinstance(data, dict):
            raise PublishError(0, f"unexpected response for release tag {tag}")
        return data

    def list_release_assets(self, repo: str, release_id: int) -> list[dict]:
        # A release carries 211+ assets and GitHub caps per_page at 100, so
        # every page must be fetched before deciding what is present or stale.
        url = f"{self.api_base}/repos/{repo}/releases/{release_id}/assets?per_page=100"
        return self.list_paginated(url, max_pages=20, must_complete=True)

    def create_draft_release(
        self,
        repo: str,
        *,
        tag: str,
        title: str,
        notes: str,
        target: str | None,
    ) -> dict:
        url = f"{self.api_base}/repos/{repo}/releases"
        payload: dict = {
            "tag_name": tag,
            "name": title,
            "body": notes,
            "draft": True,
            "prerelease": False,
        }
        if target:
            payload["target_commitish"] = target
        resp = self.request("POST", url, json_body=payload, expected=(201,))
        data = resp.json()
        if not isinstance(data, dict) or "id" not in data:
            raise PublishError(0, "create release returned invalid JSON")
        return data

    def update_release(
        self,
        repo: str,
        release_id: int,
        *,
        tag: str,
        title: str,
        notes: str,
        draft: bool,
        make_latest: str | None = None,
        target: str | None = None,
    ) -> dict:
        url = f"{self.api_base}/repos/{repo}/releases/{release_id}"
        payload: dict = {
            "tag_name": tag,
            "name": title,
            "body": notes,
            "draft": draft,
            "prerelease": False,
        }
        # GitHub rejects `make_latest` on drafts, and types it as a string enum
        # ("true" | "false" | "legacy") on published releases.
        if not draft and make_latest is not None:
            payload["make_latest"] = make_latest
        if target:
            payload["target_commitish"] = target
        resp = self.request("PATCH", url, json_body=payload, expected=(200,))
        data = resp.json()
        if not isinstance(data, dict):
            raise PublishError(0, "update release returned invalid JSON")
        return data

    def delete_release(self, repo: str, release_id: int) -> None:
        url = f"{self.api_base}/repos/{repo}/releases/{release_id}"
        self.request("DELETE", url, expected=(204, 404))

    def delete_release_asset(self, repo: str, asset_id: int) -> None:
        url = f"{self.api_base}/repos/{repo}/releases/assets/{asset_id}"
        self.request("DELETE", url, expected=(204, 404))

    def upload_asset(self, repo: str, release: dict, local: LocalAsset) -> dict:
        """Upload one asset, reconciling partial 'starter' records on failure.

        When `uploads.github.com` drops a stream or returns 502 mid-upload, it
        often leaves behind an incomplete `state="starter"` asset with that
        filename; a blind retry then fails with 422 `already_exists`. Instead
        of blind retries inside `request()`, each failed POST checks the
        release's asset list, keeps a valid completed upload if the server
        actually saved it, or deletes the broken record before trying again.
        """
        release_id = int(release["id"])
        raw_upload = str(release.get("upload_url") or "")
        upload_base = raw_upload.split("{", 1)[0] if raw_upload else (
            f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets")
        quoted_name = urllib.parse.quote(local.name, safe="")
        url = f"{upload_base}?name={quoted_name}"
        hdrs = {
            "Content-Type": local.content_type,
            "Content-Length": str(local.size),
        }

        for attempt in range(MAX_UPLOAD_RECONCILE_ATTEMPTS):
            need_reconcile = False
            last_problem = ""
            try:
                resp = self.request(
                    "POST",
                    url,
                    headers=hdrs,
                    body_path=local.path,
                    body_size=local.size,
                    timeout=UPLOAD_TIMEOUT,
                    expected=(201, 422, 500, 502, 503, 504),
                    retry_server_errors=False,
                )
                if resp.status == 201:
                    created = resp.json()
                    _verify_uploaded_asset(created, local)
                    return created
                if resp.status == 422 and not _is_already_exists_422(resp):
                    raise PublishError(422, _error_summary(resp))
                need_reconcile = True
                last_problem = f"HTTP {resp.status}: {_error_summary(resp)}"
            except TransportError as exc:
                need_reconcile = True
                last_problem = str(exc)

            assert need_reconcile
            existing = next(
                (a for a in self.list_release_assets(repo, release_id)
                 if a.get("name") == local.name),
                None,
            )
            if existing is not None:
                if _asset_matches(existing, local):
                    self._log(f"  upload of {local.name} already completed on server")
                    return existing
                self._log(f"  removing incomplete asset {local.name} "
                          f"(id={existing.get('id')}, state={existing.get('state')!r}) "
                          f"after {last_problem}")
                self.delete_release_asset(repo, int(existing["id"]))

            if attempt == MAX_UPLOAD_RECONCILE_ATTEMPTS - 1:
                raise PublishError(
                    0, f"failed to upload {local.name} after "
                       f"{MAX_UPLOAD_RECONCILE_ATTEMPTS} attempts ({last_problem})")
            delay = 2.0 * (2 ** attempt)
            self._log(f"  retrying upload of {local.name} in {delay:.0f}s "
                      f"({attempt + 1}/{MAX_UPLOAD_RECONCILE_ATTEMPTS - 1}): {last_problem}")
            self._sleep(delay)

        raise AssertionError("unreachable")


# ---------------------------------------------------- release orchestration


def _verify_complete_release(remote_assets: list[dict],
                             expected: dict[str, LocalAsset]) -> None:
    """Refuse to publish a draft unless every expected asset is uploaded intact."""
    by_name: dict[str, dict] = {}
    for remote in remote_assets:
        name = remote.get("name")
        if not isinstance(name, str):
            raise PublishError(0, f"remote asset missing name: {remote!r}")
        by_name[name] = remote

    missing = sorted(set(expected) - set(by_name))
    extra = sorted(set(by_name) - set(expected))
    if missing:
        raise PublishError(
            0, f"release missing {len(missing)} assets (first: {missing[0]})")
    if extra:
        raise PublishError(
            0, f"release still carries {len(extra)} unexpected assets (first: {extra[0]})")
    for name, local in expected.items():
        _verify_uploaded_asset(by_name[name], local)


def _log_progress(log: Callable[[str], None], done_count: int,
                  total: int, name: str) -> None:
    if done_count == 1 or done_count == total or done_count % 25 == 0:
        log(f"  [{done_count}/{total}] uploaded {name}")


def publish_release(
    client: GitHubClient,
    *,
    repo: str,
    tag: str,
    title: str,
    notes: str,
    assets: list[LocalAsset],
    target: str | None = None,
    clean_stale_drafts: bool = True,
    log: Callable[[str], None] = print,
) -> dict:
    """Publish or update `tag` with zero downtime for `releases/latest/download/*`."""
    expected = {a.name: a for a in assets}
    total_bytes = sum(a.size for a in assets)
    log(f"publishing {tag} to {repo}: {len(assets)} assets "
        f"({total_bytes / (1024 * 1024):.1f} MiB)")

    releases = client.list_releases(repo)
    published = next(
        (r for r in releases if r.get("tag_name") == tag and not r.get("draft")),
        None,
    )
    if published is None:
        looked_up = client.get_release_by_tag(repo, tag)
        if looked_up is not None and not looked_up.get("draft"):
            published = looked_up

    same_tag_drafts = [
        r for r in releases if r.get("tag_name") == tag and r.get("draft")
    ]

    if published is not None:
        rel_id = int(published["id"])
        log(f"updating existing published release {tag} (id={rel_id}) in place")
        for stray in same_tag_drafts:
            log(f"  removing redundant draft id={stray['id']} for {tag}")
            client.delete_release(repo, int(stray["id"]))

        existing = {a["name"]: a for a in client.list_release_assets(repo, rel_id)}
        to_upload = [a for a in assets
                     if not (a.name in existing and _asset_matches(existing[a.name], a))]
        reused = len(assets) - len(to_upload)
        if reused:
            log(f"  keeping {reused} unchanged assets (SHA-256 verified)")

        for idx, local in enumerate(to_upload, 1):
            old = existing.get(local.name)
            if old is not None:
                # Delete right before uploading so only this file has a sub-second
                # replacement window; unchanged files stay untouched throughout.
                client.delete_release_asset(repo, int(old["id"]))
            client.upload_asset(repo, published, local)
            _log_progress(log, idx, len(to_upload), local.name)

        final_assets = client.list_release_assets(repo, rel_id)
        stale = [a for a in final_assets if a.get("name") not in expected]
        for s in stale:
            log(f"  removing stale asset {s['name']}")
            client.delete_release_asset(repo, int(s["id"]))
        if stale:
            final_assets = client.list_release_assets(repo, rel_id)

        _verify_complete_release(final_assets, expected)
        result = client.update_release(
            repo,
            rel_id,
            tag=tag,
            title=title,
            notes=notes,
            draft=False,
            make_latest="true",
            target=None,
        )
        log(f"updated {tag} ({len(to_upload)} uploaded, {reused} unchanged, "
            f"{len(stale)} pruned)")
    else:
        if same_tag_drafts:
            # Keep the draft with the most already-uploaded assets so a resumed
            # run only uploads the remaining delta; drop any duplicate drafts.
            same_tag_drafts.sort(
                key=lambda r: (len(r.get("assets") or ()), int(r.get("id") or 0)),
                reverse=True,
            )
            draft = same_tag_drafts[0]
            for extra in same_tag_drafts[1:]:
                log(f"  removing duplicate draft id={extra['id']} for {tag}")
                client.delete_release(repo, int(extra["id"]))
            log(f"resuming existing draft {tag} (id={draft['id']})")
        else:
            draft = client.create_draft_release(
                repo, tag=tag, title=title, notes=notes, target=target)
            log(f"created draft release {tag} (id={draft['id']})")

        draft_id = int(draft["id"])
        existing_list = client.list_release_assets(repo, draft_id)
        kept: dict[str, dict] = {}
        for remote in existing_list:
            rname = remote.get("name")
            local_match = expected.get(rname) if isinstance(rname, str) else None
            if local_match is not None and _asset_matches(remote, local_match):
                kept[rname] = remote
            else:
                log(f"  removing stale or incomplete draft asset {rname!r}")
                client.delete_release_asset(repo, int(remote["id"]))

        to_upload = [a for a in assets if a.name not in kept]
        if kept:
            log(f"  reusing {len(kept)} verified assets already on draft")

        for idx, local in enumerate(to_upload, 1):
            client.upload_asset(repo, draft, local)
            _log_progress(log, idx, len(to_upload), local.name)

        final_assets = client.list_release_assets(repo, draft_id)
        stale = [a for a in final_assets if a.get("name") not in expected]
        for s in stale:
            log(f"  removing unexpected draft asset {s.get('name')!r}")
            client.delete_release_asset(repo, int(s["id"]))
        if stale:
            final_assets = client.list_release_assets(repo, draft_id)

        _verify_complete_release(final_assets, expected)
        result = client.update_release(
            repo,
            draft_id,
            tag=tag,
            title=title,
            notes=notes,
            draft=False,
            make_latest="true",
            target=target,
        )
        if result.get("draft") is not False:
            raise PublishError(0, f"release {tag} remained draft after publish PATCH")
        log(f"published {tag} ({len(to_upload)} uploaded, {len(kept)} reused)")

    if clean_stale_drafts:
        orphan_drafts = [
            r for r in releases
            if r.get("draft") is True and r.get("tag_name") != tag
        ]
        for orphan in orphan_drafts:
            oid = int(orphan["id"])
            otag = orphan.get("tag_name") or "<untagged>"
            try:
                log(f"  cleaning stale orphan draft {otag} (id={oid})")
                client.delete_release(repo, oid)
            except (PublishError, TransportError) as exc:
                # Today's release is already live; warn rather than failing the job.
                log(f"  warn: could not delete stale draft {otag} (id={oid}): {exc}")

    return result


# --------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True, help="owner/repo")
    ap.add_argument("--tag", required=True, help="release tag, e.g. v2026.12.09")
    ap.add_argument("--title", default=None, help="release title (defaults to --tag)")
    ap.add_argument("--notes-file", required=True, help="UTF-8 markdown file")
    ap.add_argument("--target", default=None, help="target commitish for new tags")
    ap.add_argument("--clean-stale-drafts", action="store_true",
                    help="delete leftover draft releases from older failed runs")
    ap.add_argument("assets", nargs="+", help="files to attach to the release")
    args = ap.parse_args(argv)

    if "/" not in args.repo or args.repo.count("/") != 1:
        sys.exit(f"ERROR: --repo must be owner/name, got {args.repo!r}")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token.strip():
        sys.exit("ERROR: GH_TOKEN or GITHUB_TOKEN environment variable is required")

    try:
        with open(args.notes_file, encoding="utf-8") as fh:
            notes = fh.read()
        local_assets = prepare_assets(args.assets)
        with GitHubClient(token) as client:
            publish_release(
                client,
                repo=args.repo,
                tag=args.tag,
                title=args.title or args.tag,
                notes=notes,
                assets=local_assets,
                target=args.target or None,
                clean_stale_drafts=args.clean_stale_drafts,
            )
    except (OSError, PublishError, TransportError) as exc:
        sys.exit(f"ERROR: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
