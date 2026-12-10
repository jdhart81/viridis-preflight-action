#!/usr/bin/env python3
"""Viridis Security Preflight GitHub Action (preflight-action-1210).

Runs the free first Security Preflight of an MCP server in CI and writes the
pass badge into the job summary. Python 3 standard library only.

PA1 NEVER PAYS: the action sends no payment header of any kind, holds no
    wallet, key or secret, and reads none from the environment. A 402 answer
    is reported, never paid.
PA2 FREE PATH ONLY: it posts the request file, unchanged, to the free-first
    HTTP lane (POST {api}/x402/security-preflight/security_preflight). That
    lane assesses each MCP server once for free; a repeat gets HTTP 402 and
    the action reports "free-used" with a warning, not a failure.
PA3 RECEIPT MODE ASKS FOR NO ASSESSMENT: with receipt-id set, the action only
    reads that receipt's public badge (HTTP 200 = passed, 404 = not
    verified). Repeat CI runs then never reach the paid repeat price.
PA4 THE EXAMPLE ENDPOINT IS NEVER SENT: a request still carrying the start
    page's placeholder endpoint fails locally with a plain message.
PA5 ONLY THE SERVICE'S OWN ADDRESSES: api-base must be https (http only for
    localhost, for tests); the badge markdown is built from the receipt id
    and api-base, never copied from the answer.
PA6 SERVICE TROUBLE NEVER BREAKS A BUILD: a network error, 5xx, or a 402 for
    any reason but a pass/fail answer is status "unavailable" with a warning.
    Only a returned non-pass verdict (and fail-on-fail) or a receipt that does
    not verify fails the job.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"
DEFAULT_API = "https://mcp.viridis-security.com"
SCAN_PATH = "/x402/security-preflight/security_preflight"
PLACEHOLDER = "https://your-mcp-server.example/mcp"
RECEIPT_ID = re.compile(r"vsr_[0-9a-f]{24}")
BADGE_ALT = "Preflight passed · Viridis Security"
TIMEOUT = 60
MAX_REQUEST_BYTES = 512 * 1024
# PA1: the complete set of headers this action ever sends.
HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "User-Agent": f"preflight-action/{VERSION} (github-actions)",
    "x-viridis-acquisition-source": "github",
}
ATTESTS = ("The badge shows only that a static Viridis Security Preflight of the "
           "supplied manifest, tool schemas and policy passed. It is not a runtime "
           "test or a security certification.")


class Result:
    def __init__(self, status, verdict="", receipt_id="", summary="", exit_code=0,
                 warning=""):
        self.status = status
        self.verdict = verdict
        self.receipt_id = receipt_id
        self.summary = summary
        self.exit_code = exit_code
        self.warning = warning


def api_base(value):
    """PA5: https only, except localhost over http for tests."""
    value = (value or DEFAULT_API).strip().rstrip("/")
    parsed = urllib.parse.urlparse(value)
    local = parsed.hostname in ("localhost", "127.0.0.1")
    if parsed.scheme == "https" and parsed.hostname:
        return value
    if parsed.scheme == "http" and local:
        return value
    raise ValueError("api-base must be an https address")


def badge(api, rid):
    """PA5: the badge links, built from the receipt id only."""
    svg = f"{api}/security-preflight/badge/{rid}.svg"
    verify = f"{api}/security-preflight/verify/{rid}"
    return svg, verify, f"[![{BADGE_ALT}]({svg})]({verify})"


def _safe(text, limit=200):
    """Plain one-line text for the summary."""
    text = re.sub(r"[\x00-\x1f`<>\[\]|]", " ", str(text or ""))
    return text[:limit].strip()


def _http(method, url, body=None, opener=None):
    """(status, parsed json or None). Sends HEADERS and nothing else."""
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=dict(HEADERS))
    open_ = opener or urllib.request.urlopen
    try:
        with open_(req, timeout=TIMEOUT) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as err:
        status, raw = err.code, err.read() if hasattr(err, "read") else b""
    try:
        return status, json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError):
        return status, None


def pass_summary(api, rid, endpoint, date, fresh):
    svg, verify, md = badge(api, rid)
    head = ("## Viridis Security Preflight: passed" if fresh
            else "## Viridis Security Preflight: badge verified")
    lines = [head, "",
             f"[![{BADGE_ALT}]({svg})]({verify})", ""]
    if endpoint:
        lines.append(f"Server: {_safe(endpoint)}")
    lines.append(f"Receipt: {rid}" + (f", {_safe(date, 40)}" if date else ""))
    lines += ["", "Add the badge to your README:", "", "```markdown", md, "```", ""]
    if fresh:
        lines += [f"Keep the badge on later runs without a new assessment: add "
                  f"`receipt-id: {rid}` to this step. The free assessment is one "
                  f"per server; repeats are paid, and this action never pays.", ""]
    lines += [ATTESTS, ""]
    return "\n".join(lines)


def fail_summary(body):
    evidence = body.get("evidence") if isinstance(body.get("evidence"), dict) else {}
    checks = [c for c in evidence.get("checks") or []
              if isinstance(c, dict) and c.get("status") not in ("pass", "passed")]
    lines = [f"## Viridis Security Preflight: {_safe(body.get('verdict'), 20)}", "",
             "The server did not pass. Fix these and run again:", ""]
    for c in checks[:20]:
        lines.append(f"- {_safe(c.get('check_id'), 20)} ({_safe(c.get('status'), 20)}): "
                     f"{_safe(c.get('summary'))}")
    if not checks:
        lines.append("- See the job log for the full answer.")
    lines += ["", "No badge is issued for a result that did not pass. Repeat "
              "assessments of the same server are paid, and this action never pays, "
              "so the next run of this step will report that the free assessment was "
              "used.", ""]
    return "\n".join(lines)


def run_receipt(api, rid, opener=None):
    """PA3: confirm an earlier passing receipt's badge."""
    if not RECEIPT_ID.fullmatch(rid):
        return Result("not-verified", summary="## Viridis Security Preflight: receipt id "
                      "not recognised\n\nreceipt-id should look like vsr_ followed by "
                      "24 hex characters.\n", exit_code=1, receipt_id="")
    svg, _verify, _md = badge(api, rid)
    try:
        status, _ = _http("GET", svg, opener=opener)
    except Exception as err:                                   # PA6
        return Result("unavailable", receipt_id=rid,
                      summary="## Viridis Security Preflight: service unavailable\n\n"
                              "The badge could not be read just now; the job was not "
                              "failed for this.\n",
                      warning=f"Preflight badge check unavailable: {_safe(err)}")
    if status == 200:
        return Result("passed", verdict="pass", receipt_id=rid,
                      summary=pass_summary(api, rid, "", "", fresh=False))
    if status == 404:
        return Result("not-verified", receipt_id=rid, exit_code=1,
                      summary=(f"## Viridis Security Preflight: not verified\n\n"
                               f"Receipt {rid} does not show a passing badge.\n"))
    return Result("unavailable", receipt_id=rid,
                  summary="## Viridis Security Preflight: service unavailable\n\n"
                          f"The badge check answered HTTP {status}; the job was not "
                          "failed for this.\n",
                  warning=f"Preflight badge check answered HTTP {status}")


def run_scan(api, request, fail_on_fail=True, opener=None):
    """PA1/PA2/PA4/PA6: one free-first assessment."""
    manifest = request.get("manifest") if isinstance(request, dict) else None
    endpoint = manifest.get("endpoint") if isinstance(manifest, dict) else None
    if not isinstance(endpoint, str) or not endpoint.strip():
        return Result("failed", exit_code=1,
                      summary="## Viridis Security Preflight: request incomplete\n\n"
                              "The request file needs manifest.endpoint, your MCP "
                              "server's address.\n")
    if endpoint.strip().rstrip("/").lower() == PLACEHOLDER:          # PA4
        return Result("failed", exit_code=1,
                      summary="## Viridis Security Preflight: replace the example\n\n"
                              "manifest.endpoint is still the example placeholder. Put "
                              "your own MCP server's endpoint, tools and policy in the "
                              "request file; the first assessment of your server is "
                              "free.\n")
    try:
        status, body = _http("POST", api + SCAN_PATH, body=request, opener=opener)
    except Exception as err:                                         # PA6
        return Result("unavailable",
                      summary="## Viridis Security Preflight: service unavailable\n\n"
                              "The Preflight service could not be reached; the job was "
                              "not failed for this.\n",
                      warning=f"Preflight unavailable: {_safe(err)}")
    body = body if isinstance(body, dict) else {}
    if status == 200 and body.get("verdict"):
        verdict = str(body.get("verdict"))
        receipt = body.get("receipt") if isinstance(body.get("receipt"), dict) else {}
        rid = receipt.get("receipt_id") if isinstance(receipt.get("receipt_id"), str) else ""
        if verdict == "pass" and RECEIPT_ID.fullmatch(rid):
            return Result("passed", verdict=verdict, receipt_id=rid,
                          summary=pass_summary(api, rid, endpoint,
                                               receipt.get("issued_at", ""), fresh=True))
        return Result("failed", verdict=verdict, receipt_id="",
                      summary=fail_summary(body), exit_code=1 if fail_on_fail else 0)
    if status == 402:                                                # PA1/PA2
        block = body.get("viridis_free_first") if isinstance(
            body.get("viridis_free_first"), dict) else {}
        reason = str(block.get("reason") or "")
        if "already been used" in reason:
            return Result("free-used",
                          summary="## Viridis Security Preflight: free assessment "
                                  "already used\n\nThe free first Preflight for this "
                                  "server was used earlier. Repeat assessments are paid, "
                                  "and this action never pays. To keep showing the badge, "
                                  "set `receipt-id` in this step to the receipt id from "
                                  "the passing run (vsr_...).\n",
                          warning="Free Preflight already used for this server; set "
                                  "receipt-id to keep the badge.")
        return Result("unavailable",
                      summary="## Viridis Security Preflight: no free assessment right "
                              "now\n\nThe service did not offer a free assessment for "
                              "this request just now (HTTP 402). This action never pays; "
                              "the job was not failed for this.\n"
                              + (f"\n{_safe(reason, 400)}\n" if reason else ""),
                      warning="No free Preflight available right now (HTTP 402).")
    return Result("unavailable",
                  summary="## Viridis Security Preflight: service unavailable\n\n"
                          f"The service answered HTTP {status}; the job was not failed "
                          "for this.\n",
                  warning=f"Preflight answered HTTP {status}")


def _write_outputs(result, api, env):
    md = verify = ""
    if result.status == "passed" and result.receipt_id:
        _svg, verify, md = badge(api, result.receipt_id)
    out_path = env.get("GITHUB_OUTPUT")
    values = {"status": result.status, "verdict": result.verdict,
              "receipt-id": result.receipt_id, "badge-markdown": md,
              "verify-url": verify}
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            for k, v in values.items():
                fh.write(f"{k}={v}\n")
    summary_path = env.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(result.summary + "\n")
    return values


def main(env=None, opener=None):
    env = os.environ if env is None else env
    try:
        api = api_base(env.get("PREFLIGHT_API_BASE"))
    except ValueError as err:
        print(f"::error::{err}")
        return 1
    rid = (env.get("PREFLIGHT_RECEIPT_ID") or "").strip()
    fail_on_fail = (env.get("PREFLIGHT_FAIL_ON_FAIL") or "true").strip().lower() != "false"
    if rid:
        result = run_receipt(api, rid, opener=opener)
    else:
        path = env.get("PREFLIGHT_REQUEST_FILE") or ".viridis/preflight.json"
        try:
            if os.path.getsize(path) > MAX_REQUEST_BYTES:
                raise ValueError("request file is larger than 512 KB")
            with open(path, encoding="utf-8") as fh:
                request = json.load(fh)
            if not isinstance(request, dict):
                raise ValueError("request file must hold one JSON object")
        except (OSError, ValueError) as err:
            print(f"::error::Preflight request file {path}: {err}")
            return 1
        result = run_scan(api, request, fail_on_fail=fail_on_fail, opener=opener)
    _write_outputs(result, api, env)
    print(result.summary)
    if result.warning:
        print(f"::warning::{result.warning}")
    if result.exit_code:
        print(f"::error::Viridis Security Preflight: {result.status}")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
