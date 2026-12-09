#!/usr/bin/env python3
"""
test_publish.py — offline tests for zero-downtime GitHub release publishing.

    python3 build/test_publish.py

Covers sliding-window rate pacing across 215+ uploads, HTTP 403/429 secondary
rate-limit backoff, 3-page asset pagination, resuming half-uploaded drafts
without re-uploading verified files, reconciling broken `state="starter"`
uploads (`422 already_exists`), same-day in-place updates, and pre-publish
integrity gates.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import publish_release as pub  # noqa: E402
from publish_release import (  # noqa: E402
    APIResponse,
    GitHubClient,
    PublishError,
    RateLimiter,
    TransportError,
    prepare_assets,
    publish_release,
)
from testkit import done, eq, ok  # noqa: E402


class FakeClock:
    """Deterministic monotonic + wall clock advanced by sleep()."""

    def __init__(self, start: float = 1_000_000.0):
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds >= 0, seconds
        self.sleeps.append(seconds)
        self.now += seconds


def _read_payload(body) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    if hasattr(body, "read"):
        return body.read()
    raise TypeError(f"unexpected body type: {type(body)!r}")


def _json_resp(status: int, obj, headers: dict[str, str] | None = None) -> APIResponse:
    raw = json.dumps(obj).encode("utf-8") if obj is not None else b""
    hdrs = {"content-type": "application/json", **(headers or {})}
    return APIResponse(status, hdrs, raw)


class FakeGitHubServer:
    """In-memory simulation of GitHub Releases API + uploads.github.com."""

    def __init__(self, repo: str = "Arman2122/IR-Geo-DB", per_page: int = 100):
        self.repo = repo
        self.per_page = per_page
        self.next_release_id = 100
        self.next_asset_id = 5000
        self.releases: dict[int, dict] = {}
        self.assets: dict[int, list[dict]] = {}
        self.calls: list[tuple[str, str]] = []
        self.patch_payloads: list[dict] = []
        self.create_payloads: list[dict] = []
        # Optional fault injection hooks: list of callables `(method, url, body_bytes) -> APIResponse | Exception | None`
        self.hooks: list = []
        self.corrupt_next_digest: str | None = None

    def seed_release(
        self,
        tag: str,
        *,
        draft: bool,
        assets: list[dict] | None = None,
        body: str = "old",
    ) -> dict:
        rid = self.next_release_id
        self.next_release_id += 1
        asset_list = [dict(a) for a in (assets or ())]
        rel = {
            "id": rid,
            "tag_name": tag,
            "name": tag,
            "body": body,
            "draft": draft,
            "prerelease": False,
            "upload_url": (
                f"https://uploads.github.com/repos/{self.repo}"
                f"/releases/{rid}/assets{{?name,label}}"
            ),
            "assets": asset_list,
        }
        self.releases[rid] = rel
        self.assets[rid] = asset_list
        return rel

    def seed_asset(
        self,
        release_id: int,
        name: str,
        content: bytes,
        *,
        state: str = "uploaded",
        digest: str | None = "auto",
    ) -> dict:
        aid = self.next_asset_id
        self.next_asset_id += 1
        if digest == "auto":
            digest_val: str | None = f"sha256:{hashlib.sha256(content).hexdigest()}"
        else:
            digest_val = digest
        rec = {
            "id": aid,
            "name": name,
            "size": len(content),
            "state": state,
            "digest": digest_val,
        }
        self.assets[release_id].append(rec)
        return rec

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body=None,
        timeout: float = 120.0,
    ) -> APIResponse:
        raw = _read_payload(body)
        self.calls.append((method, url))
        assert headers.get("Authorization") == "Bearer test-token", headers

        for hook in list(self.hooks):
            outcome = hook(method, url, raw)
            if outcome is not None:
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

        parts = urllib.parse.urlsplit(url)
        path = parts.path
        query = urllib.parse.parse_qs(parts.query)

        if parts.hostname == "uploads.github.com":
            # POST /repos/{owner}/{repo}/releases/{id}/assets?name=...
            prefix = f"/repos/{self.repo}/releases/"
            assert method == "POST" and path.startswith(prefix) and path.endswith("/assets")
            rid = int(path[len(prefix):-len("/assets")])
            name = query["name"][0]
            assert int(headers["Content-Length"]) == len(raw)
            if any(a["name"] == name for a in self.assets[rid]):
                return _json_resp(422, {
                    "message": "Validation Failed",
                    "errors": [{"resource": "ReleaseAsset", "code": "already_exists", "field": "name"}],
                })
            digest = self.corrupt_next_digest or f"sha256:{hashlib.sha256(raw).hexdigest()}"
            self.corrupt_next_digest = None
            rec = self.seed_asset(rid, name, raw, state="uploaded", digest=digest)
            return _json_resp(201, rec)

        base = f"/repos/{self.repo}/releases"
        if method == "GET" and path == base:
            page = int(query.get("page", ["1"])[0])
            ordered = sorted(self.releases.values(), key=lambda r: r["id"], reverse=True)
            # Reflect live asset list on each release summary.
            snapshots = [{**r, "assets": list(self.assets[r["id"]])} for r in ordered]
            return self._paginate(url, snapshots, page)

        if method == "POST" and path == base:
            payload = json.loads(raw.decode("utf-8"))
            self.create_payloads.append(payload)
            if "make_latest" in payload and payload.get("draft"):
                return _json_resp(422, {"message": "Draft cannot be marked latest"})
            rel = self.seed_release(
                payload["tag_name"],
                draft=bool(payload.get("draft", False)),
                body=payload.get("body", ""),
            )
            return _json_resp(201, rel)

        if method == "GET" and path.startswith(f"{base}/tags/"):
            tag = urllib.parse.unquote(path[len(f"{base}/tags/"):])
            # GitHub's /releases/tags/{tag} endpoint ignores drafts.
            for r in self.releases.values():
                if r["tag_name"] == tag and not r["draft"]:
                    return _json_resp(200, {**r, "assets": list(self.assets[r["id"]])})
            return _json_resp(404, {"message": "Not Found"})

        if path.startswith(f"{base}/assets/"):
            aid = int(path[len(f"{base}/assets/"):])
            assert method == "DELETE"
            for rid, alist in self.assets.items():
                before = len(alist)
                self.assets[rid] = [a for a in alist if a["id"] != aid]
                if len(self.assets[rid]) != before:
                    return APIResponse(204, {}, b"")
            return _json_resp(404, {"message": "Not Found"})

        if path.startswith(f"{base}/") and path.endswith("/assets"):
            rid = int(path[len(f"{base}/"):-len("/assets")])
            assert method == "GET"
            page = int(query.get("page", ["1"])[0])
            return self._paginate(url, list(self.assets[rid]), page)

        if path.startswith(f"{base}/"):
            rid = int(path[len(f"{base}/"):])
            if rid not in self.releases:
                return _json_resp(404, {"message": "Not Found"})
            if method == "DELETE":
                del self.releases[rid]
                del self.assets[rid]
                return APIResponse(204, {}, b"")
            if method == "PATCH":
                payload = json.loads(raw.decode("utf-8"))
                self.patch_payloads.append(payload)
                if payload.get("draft") and "make_latest" in payload:
                    return _json_resp(422, {"message": "Draft cannot be marked latest"})
                if "make_latest" in payload and not isinstance(payload["make_latest"], str):
                    return _json_resp(422, {"message": "make_latest must be string"})
                rel = self.releases[rid]
                for k in ("tag_name", "name", "body", "draft", "prerelease"):
                    if k in payload:
                        rel[k] = payload[k]
                return _json_resp(200, {**rel, "assets": list(self.assets[rid])})

        raise AssertionError(f"unhandled {method} {url}")

    def _paginate(self, url: str, items: list[dict], page: int) -> APIResponse:
        start = (page - 1) * self.per_page
        end = start + self.per_page
        chunk = items[start:end]
        hdrs: dict[str, str] = {}
        if end < len(items):
            parts = urllib.parse.urlsplit(url)
            q = urllib.parse.parse_qs(parts.query)
            q["page"] = [str(page + 1)]
            next_q = urllib.parse.urlencode({k: v[0] for k, v in q.items()})
            next_url = urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path, next_q, ""))
            hdrs["link"] = f'<{next_url}>; rel="next"'
        return _json_resp(200, chunk, hdrs)


def _write_files(dirpath: str, spec: dict[str, bytes]) -> list[str]:
    paths: list[str] = []
    for name, content in spec.items():
        p = os.path.join(dirpath, name)
        with open(p, "wb") as fh:
            fh.write(content)
        paths.append(p)
    return paths


def _silent(_msg: str) -> None:
    pass


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # 1. Local asset preparation, hashing, content-types, and validation
        d1 = os.path.join(tmp, "a1")
        os.makedirs(d1)
        p_files = _write_files(d1, {
            "geosite.dat": b"\x08\x01protobuf",
            "SHA256SUMS": b"abc  geosite.dat\n",
            "manifest.json": b"{}",
            "empty.txt": b"",
            "bundle.zip": b"PK\x03\x04",
        })
        prepared = prepare_assets(p_files)
        eq([a.name for a in prepared],
           ["SHA256SUMS", "bundle.zip", "empty.txt", "geosite.dat", "manifest.json"],
           "prepare_assets: sorted deterministically by basename")
        by_name = {a.name: a for a in prepared}
        eq(by_name["geosite.dat"].content_type, "application/octet-stream",
           "prepare_assets: binary .dat content-type")
        eq(by_name["SHA256SUMS"].content_type, "text/plain; charset=utf-8",
           "prepare_assets: SHA256SUMS content-type")
        eq(by_name["manifest.json"].content_type, "application/json",
           "prepare_assets: .json content-type")
        eq(by_name["bundle.zip"].content_type, "application/zip",
           "prepare_assets: .zip content-type")
        eq(by_name["empty.txt"].size, 0, "prepare_assets: 0-byte asset allowed")
        eq(by_name["empty.txt"].sha256, hashlib.sha256(b"").hexdigest(),
           "prepare_assets: 0-byte sha256")

        sub = os.path.join(d1, "sub")
        os.makedirs(sub)
        dup = _write_files(sub, {"geosite.dat": b"other"})[0]
        try:
            prepare_assets([os.path.join(d1, "geosite.dat"), dup])
            ok(False, "prepare_assets: duplicate basename must fail")
        except PublishError as exc:
            ok("duplicate asset basename" in str(exc),
               "prepare_assets: rejects duplicate basenames")

        # 2. RateLimiter mathematical guarantees across 215 back-to-back POSTs
        clk = FakeClock()
        lim = RateLimiter(clock=clk, sleep=clk.sleep)
        post_times: list[float] = []
        for _ in range(215):
            lim.acquire("POST")
            post_times.append(clk.now)

        min_gap = min(b - a for a, b in zip(post_times, post_times[1:]))
        ok(min_gap >= pub.MIN_MUTATION_INTERVAL - 1e-6,
           "RateLimiter: enforces min_mutation_interval between every POST")

        # Sliding 60.0-second check: in ANY 60.0s window, mutations <= 72 and points <= 360 (< 900).
        right = 0
        worst_in_60s = 0
        for left, t_start in enumerate(post_times):
            while right < len(post_times) and post_times[right] - t_start < 60.0:
                right += 1
            worst_in_60s = max(worst_in_60s, right - left)
        ok(worst_in_60s <= pub.MAX_MUTATIONS_PER_MINUTE,
           f"RateLimiter: max POSTs in any 60s window is {worst_in_60s} (<= {pub.MAX_MUTATIONS_PER_MINUTE}, far below GitHub's 180 ceiling)")
        total_elapsed = post_times[-1] - post_times[0]
        ok(150.0 <= total_elapsed <= 240.0,
           f"RateLimiter: 215 uploads pace cleanly in ~3 min ({total_elapsed:.1f}s)")

        # Point budget check when GETs + POSTs combine
        clk_pts = FakeClock()
        lim_pts = RateLimiter(
            min_mutation_interval=0.0,
            max_mutations_per_minute=100,
            max_points_per_minute=12,
            window_seconds=60.0,
            clock=clk_pts,
            sleep=clk_pts.sleep,
        )
        lim_pts.acquire("POST")  # 5 pts (5)
        lim_pts.acquire("POST")  # 5 pts (10)
        lim_pts.acquire("GET")   # 1 pt  (11)
        lim_pts.acquire("GET")   # 1 pt  (12)
        eq(clk_pts.sleeps, [], "RateLimiter: no sleep while under 12-point cap")
        lim_pts.acquire("POST")  # needs 5 pts -> must wait 60s for first POST to expire
        eq(len(clk_pts.sleeps), 1, "RateLimiter: sleeps when point budget exceeded")
        ok(abs(clk_pts.sleeps[0] - 60.0) < 1e-6, "RateLimiter: waits exact window expiry")

        # 3. Secondary & primary rate-limit backoff vs non-rate-limit 403
        srv_rl = FakeGitHubServer()
        clk_rl = FakeClock()
        hits = {"n": 0}

        def rl_hook(method: str, url: str, _raw: bytes):
            if method == "GET" and url.endswith("/releases?per_page=100"):
                hits["n"] += 1
                if hits["n"] == 1:
                    # Exact production error from Dec 6-9: 403 without Retry-After
                    return _json_resp(403, {
                        "message": "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.",
                    })
                if hits["n"] == 2:
                    # 429 with explicit Retry-After
                    return _json_resp(429, {"message": "slow down"}, {"retry-after": "12"})
                if hits["n"] == 3:
                    # Primary quota exhausted until wall_clock + 30
                    return _json_resp(403, {"message": "API rate limit exceeded"}, {
                        "x-ratelimit-remaining": "0",
                        "x-ratelimit-reset": str(int(clk_rl.now + 30)),
                    })
            return None

        srv_rl.hooks.append(rl_hook)
        client_rl = GitHubClient(
            "test-token",
            transport=srv_rl,
            limiter=RateLimiter(min_mutation_interval=0, clock=clk_rl, sleep=clk_rl.sleep),
            wall_clock=clk_rl,
            sleep=clk_rl.sleep,
            log=_silent,
        )
        eq(client_rl.list_releases(srv_rl.repo), [],
           "rate-limit retry: recovers after 403 secondary, 429 Retry-After, and primary reset")
        eq([round(s) for s in clk_rl.sleeps], [65, 13, 31],
           "rate-limit retry: exact backoff durations (65s default, Retry-After+1, reset+1)")

        # Hard permission 403 must fail immediately without sleeping
        srv_perm = FakeGitHubServer()
        clk_perm = FakeClock()
        srv_perm.hooks.append(lambda m, u, r: _json_resp(
            403, {"message": "Resource not accessible by integration"}))
        client_perm = GitHubClient(
            "test-token",
            transport=srv_perm,
            limiter=RateLimiter(min_mutation_interval=0, clock=clk_perm, sleep=clk_perm.sleep),
            wall_clock=clk_perm,
            sleep=clk_perm.sleep,
            log=_silent,
        )
        try:
            client_perm.list_releases(srv_perm.repo)
            ok(False, "permission 403 must fail immediately")
        except PublishError as exc:
            eq(exc.status, 403, "permission 403: raises HTTP 403")
            eq(clk_perm.sleeps, [], "permission 403: zero retry sleeps")

        # 4. Full 211-asset new-day draft -> paginated verification -> atomic publish
        d211 = os.path.join(tmp, "a211")
        os.makedirs(d211)
        spec_211 = {f"asset-{i:03d}.txt": f"payload-{i}\n".encode() for i in range(211)}
        assets_211 = prepare_assets(_write_files(d211, spec_211))

        srv_211 = FakeGitHubServer(per_page=100)  # forces 3 pages for 211 assets
        srv_211.seed_release("v2026.12.05", draft=False)
        clk_211 = FakeClock()
        client_211 = GitHubClient(
            "test-token",
            transport=srv_211,
            limiter=RateLimiter(clock=clk_211, sleep=clk_211.sleep),
            wall_clock=clk_211,
            sleep=clk_211.sleep,
            log=_silent,
        )
        res_211 = publish_release(
            client_211,
            repo=srv_211.repo,
            tag="v2026.12.09",
            title="v2026.12.09",
            notes="# Notes",
            assets=assets_211,
            target="deadbeef",
            log=_silent,
        )
        eq(res_211["draft"], False, "211-asset publish: draft flipped to published")
        eq(len(srv_211.assets[res_211["id"]]), 211,
           "211-asset publish: all 211 assets attached across 3 paginated pages")
        eq(srv_211.create_payloads[0]["draft"], True,
           "211-asset publish: created as draft first so latest/download/ never 404s")
        ok("make_latest" not in srv_211.create_payloads[0],
           "211-asset publish: make_latest omitted while draft")
        eq(srv_211.patch_payloads[-1]["make_latest"], "true",
           "211-asset publish: make_latest='true' sent on atomic publish PATCH")

        # 5. Resume half-uploaded draft (180 valid + 1 starter + 1 stale) + clean orphan drafts
        srv_res = FakeGitHubServer(per_page=100)
        srv_res.seed_release("v2026.12.05", draft=False)
        orphan_06 = srv_res.seed_release("v2026.12.06", draft=True)
        orphan_07 = srv_res.seed_release("v2026.12.07", draft=True)
        orphan_08 = srv_res.seed_release("v2026.12.08", draft=True)

        # Duplicate smaller draft for v2026.12.09 that should be discarded
        dup_09 = srv_res.seed_release("v2026.12.09", draft=True)
        srv_res.seed_asset(dup_09["id"], "asset-000.txt", spec_211["asset-000.txt"])

        # Main interrupted draft with 180 good assets, 1 corrupted, 1 starter, 1 obsolete
        main_09 = srv_res.seed_release("v2026.12.09", draft=True)
        for i in range(180):
            name = f"asset-{i:03d}.txt"
            srv_res.seed_asset(main_09["id"], name, spec_211[name])
        srv_res.seed_asset(main_09["id"], "asset-180.txt", b"corrupted-bytes")
        srv_res.seed_asset(main_09["id"], "asset-181.txt", b"", state="starter", digest=None)
        srv_res.seed_asset(main_09["id"], "removed-format.txt", b"old")

        clk_res = FakeClock()
        client_res = GitHubClient(
            "test-token",
            transport=srv_res,
            limiter=RateLimiter(clock=clk_res, sleep=clk_res.sleep),
            wall_clock=clk_res,
            sleep=clk_res.sleep,
            log=_silent,
        )
        res_out = publish_release(
            client_res,
            repo=srv_res.repo,
            tag="v2026.12.09",
            title="v2026.12.09",
            notes="# Resumed",
            assets=assets_211,
            clean_stale_drafts=True,
            log=_silent,
        )
        upload_posts = [u for m, u in srv_res.calls
                        if m == "POST" and "uploads.github.com" in u]
        eq(len(upload_posts), 31,
           "draft resume: reuses 180 SHA-256 verified assets and uploads only the 31 missing/bad ones")
        eq(res_out["id"], main_09["id"], "draft resume: kept the 180-asset draft")
        eq(res_out["draft"], False, "draft resume: published after completion")
        eq(len(srv_res.assets[main_09["id"]]), 211, "draft resume: exact 211 final assets")
        ok(dup_09["id"] not in srv_res.releases, "draft resume: deleted duplicate same-tag draft")
        ok(all(o["id"] not in srv_res.releases for o in (orphan_06, orphan_07, orphan_08)),
           "draft resume: cleaned up stale orphan drafts v2026.12.06..08")
        ok(any(r["tag_name"] == "v2026.12.05" for r in srv_res.releases.values()),
           "draft resume: never touches older published releases")

        # 6. Mid-upload failure leaving a ghost `state="starter"` asset + dropped 201 recovery
        d_rec = os.path.join(tmp, "arec")
        os.makedirs(d_rec)
        rec_spec = {"alpha.bin": b"alpha-data", "beta.bin": b"beta-data"}
        rec_assets = prepare_assets(_write_files(d_rec, rec_spec))

        srv_rec = FakeGitHubServer()
        clk_rec = FakeClock()
        fault_state = {"alpha": 0, "beta": 0}

        def upload_faults(method: str, url: str, raw: bytes):
            if method == "POST" and "uploads.github.com" in url:
                rid = int(url.split("/releases/")[1].split("/assets")[0])
                if "name=alpha.bin" in url and fault_state["alpha"] == 0:
                    fault_state["alpha"] += 1
                    # Server creates broken 'starter' asset then returns 502;
                    # if client didn't reconcile, next POST would get 422 already_exists!
                    srv_rec.seed_asset(rid, "alpha.bin", b"", state="starter", digest=None)
                    return _json_resp(502, {"message": "Bad Gateway"})
                if "name=beta.bin" in url and fault_state["beta"] == 0:
                    fault_state["beta"] += 1
                    # Server actually completes upload, then connection resets before 201 arrives!
                    srv_rec.seed_asset(rid, "beta.bin", raw, state="uploaded")
                    raise TransportError("RemoteDisconnected")
            return None

        srv_rec.hooks.append(upload_faults)
        client_rec = GitHubClient(
            "test-token",
            transport=srv_rec,
            limiter=RateLimiter(min_mutation_interval=0, clock=clk_rec, sleep=clk_rec.sleep),
            wall_clock=clk_rec,
            sleep=clk_rec.sleep,
            log=_silent,
        )
        res_rec = publish_release(
            client_rec,
            repo=srv_rec.repo,
            tag="v2026.12.10",
            title="v2026.12.10",
            notes="notes",
            assets=rec_assets,
            log=_silent,
        )
        eq(res_rec["draft"], False, "upload reconciliation: release published cleanly")
        eq(sorted(a["name"] for a in srv_rec.assets[res_rec["id"]]),
           ["alpha.bin", "beta.bin"],
           "upload reconciliation: starter cleaned and completed upload detected")
        beta_posts = [u for m, u in srv_rec.calls if m == "POST" and "name=beta.bin" in u]
        eq(len(beta_posts), 1,
           "upload reconciliation: dropped 201 detected via server digest without re-uploading")

        # 7. Same-day in-place update of an already-published release
        d_inp = os.path.join(tmp, "ainp")
        os.makedirs(d_inp)
        inp_assets = prepare_assets(_write_files(d_inp, {
            "unchanged.txt": b"same",
            "updated.txt": b"v2-bytes",
            "added.txt": b"brand-new",
        }))
        srv_inp = FakeGitHubServer()
        pub_rel = srv_inp.seed_release("v2026.12.09", draft=False, body="old notes")
        unchanged_rec = srv_inp.seed_asset(pub_rel["id"], "unchanged.txt", b"same")
        srv_inp.seed_asset(pub_rel["id"], "updated.txt", b"v1-bytes")
        srv_inp.seed_asset(pub_rel["id"], "obsolete.txt", b"remove-me")

        clk_inp = FakeClock()
        client_inp = GitHubClient(
            "test-token",
            transport=srv_inp,
            limiter=RateLimiter(min_mutation_interval=0, clock=clk_inp, sleep=clk_inp.sleep),
            wall_clock=clk_inp,
            sleep=clk_inp.sleep,
            log=_silent,
        )
        res_inp = publish_release(
            client_inp,
            repo=srv_inp.repo,
            tag="v2026.12.09",
            title="v2026.12.09",
            notes="new notes",
            assets=inp_assets,
            log=_silent,
        )
        eq(res_inp["body"], "new notes", "in-place update: notes refreshed")
        ok(all(p.get("draft") is False for p in srv_inp.patch_payloads),
           "in-place update: never reverts published release to draft")
        final_by_name = {a["name"]: a for a in srv_inp.assets[pub_rel["id"]]}
        eq(sorted(final_by_name), ["added.txt", "unchanged.txt", "updated.txt"],
           "in-place update: added new, updated changed, pruned obsolete")
        eq(final_by_name["unchanged.txt"]["id"], unchanged_rec["id"],
           "in-place update: unchanged asset kept untouched with zero 404 window")

        # 8. Pre-publish integrity gate: digest mismatch leaves release in draft
        srv_bad = FakeGitHubServer()
        srv_bad.corrupt_next_digest = "sha256:" + ("0" * 64)
        clk_bad = FakeClock()
        client_bad = GitHubClient(
            "test-token",
            transport=srv_bad,
            limiter=RateLimiter(min_mutation_interval=0, clock=clk_bad, sleep=clk_bad.sleep),
            wall_clock=clk_bad,
            sleep=clk_bad.sleep,
            log=_silent,
        )
        try:
            publish_release(
                client_bad,
                repo=srv_bad.repo,
                tag="v2026.12.11",
                title="v2026.12.11",
                notes="notes",
                assets=rec_assets,
                log=_silent,
            )
            ok(False, "digest mismatch must abort before publishing")
        except PublishError as exc:
            ok("digest" in str(exc), "integrity gate: fails on SHA-256 mismatch")
        created_draft = next(iter(srv_bad.releases.values()))
        eq(created_draft["draft"], True,
           "integrity gate: corrupted release stays draft so latest/download/ is safe")

        # 9. Cross-host redirect strips Authorization token; HTTP-date Retry-After parsed
        seen_auth: list[tuple[str, bool]] = []
        srv_redir = FakeGitHubServer()
        orig_req = srv_redir.request

        def spy_request(method: str, url: str, headers: dict[str, str], body=None, timeout: float = 120.0):
            host = urllib.parse.urlsplit(url).hostname or ""
            seen_auth.append((host, "Authorization" in headers))
            if host == "mirror.example.test":
                return _json_resp(200, [])
            if url.endswith("/redirect-me"):
                return APIResponse(302, {"location": "https://mirror.example.test/out"}, b"")
            return orig_req(method, url, headers, body=body, timeout=timeout)

        srv_redir.request = spy_request  # type: ignore[method-assign]
        clk_redir = FakeClock()
        client_redir = GitHubClient(
            "test-token",
            transport=srv_redir,
            limiter=RateLimiter(min_mutation_interval=0, clock=clk_redir, sleep=clk_redir.sleep),
            wall_clock=clk_redir,
            sleep=clk_redir.sleep,
            log=_silent,
        )
        r_out = client_redir.request("GET", "https://api.github.com/redirect-me")
        eq(r_out.json(), [], "redirect: follows 302 on GET")
        eq(seen_auth, [("api.github.com", True), ("mirror.example.test", False)],
           "redirect: strips Authorization header when redirected off origin host")

        http_date_resp = APIResponse(
            403,
            {"retry-after": "Wed, 21 Oct 2026 07:28:30 GMT"},
            b"secondary rate limit",
        )
        # Wed, 21 Oct 2026 07:28:00 GMT == 1792567680
        eq(round(pub._rate_limit_delay(http_date_resp, 0, 1792567680.0) or 0), 31,
           "Retry-After: parses RFC 7231 HTTP-date header")

        # 10. CLI argument & token validation
        notes_p = os.path.join(tmp, "NOTES.md")
        with open(notes_p, "w", encoding="utf-8") as fh:
            fh.write("# Release notes\n")

        saved_gh = os.environ.pop("GH_TOKEN", None)
        saved_ght = os.environ.pop("GITHUB_TOKEN", None)
        try:
            try:
                pub.main(["--repo", "badrepo", "--tag", "v1", "--notes-file", notes_p, rec_assets[0].path])
                ok(False, "CLI: bad --repo must exit")
            except SystemExit as exc:
                ok("--repo must be owner/name" in str(exc.code), "CLI: rejects malformed --repo")

            try:
                pub.main(["--repo", "o/r", "--tag", "v1", "--notes-file", notes_p, rec_assets[0].path])
                ok(False, "CLI: missing token must exit")
            except SystemExit as exc:
                ok("GH_TOKEN" in str(exc.code), "CLI: rejects missing GH_TOKEN/GITHUB_TOKEN")
        finally:
            if saved_gh is not None:
                os.environ["GH_TOKEN"] = saved_gh
            if saved_ght is not None:
                os.environ["GITHUB_TOKEN"] = saved_ght

    done()


if __name__ == "__main__":
    main()
