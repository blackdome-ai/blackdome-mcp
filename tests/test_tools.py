"""Offline tests for blackdome-mcp using httpx MockTransport (no live calls).

Each test patches the module's httpx.AsyncClient so that requests are routed
through a MockTransport handler that captures the outgoing request and returns
a canned response. This lets us assert URL/params construction, password
masking, the export_iocs format branch, error mapping, and keyless headers
without ever touching a real server.
"""

import ast
import json
import os
import re
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

import blackdome_mcp.server as server

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


# ---------------------------------------------------------------------------
# Immutable release consistency
# ---------------------------------------------------------------------------

_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
_RELEASE_GATE_SCRIPT = _PACKAGE_ROOT / "scripts/check_release_artifact.py"
_RELEASE_VERSION = "0.5.6"
_CANONICAL_SERVER_NAME = "io.github.blackdome-ai/blackdome-mcp"
_RELEASE_TOOL_NAMES = (
    "lookup_attacker_ip",
    "top_attackers",
    "attack_map",
    "attack_heatmap",
    "credential_preview",
    "recent_iocs",
    "ioc_trends",
    "export_iocs",
    "search_credentials",
    "credential_stats",
    "list_payloads",
    "get_actor",
    "list_notable_sessions",
    "get_session_transcript",
    "list_detonations",
    "get_detonation_report",
    "get_artifact",
    "whoami",
    "explain_ioc",
    "compare_samples",
    "get_evidence_cluster",
    "get_reproducible_novelty",
    "get_threatdrop_case",
    "get_takedown_status",
    "list_catalogue_families",
    "get_catalogue_family",
    "get_catalogue_specimen",
    "search_catalogue",
    "recent_catalogue_specimens",
)
_README_TOOL_NAMES = (
    "lookup_attacker_ip",
    "top_attackers",
    "attack_map",
    "attack_heatmap",
    "credential_preview",
    "recent_iocs",
    "ioc_trends",
    "export_iocs",
    "search_credentials",
    "credential_stats",
    "list_payloads",
    "get_actor",
    "list_notable_sessions",
    "get_session_transcript",
    "list_detonations",
    "get_detonation_report",
    "get_artifact",
    "explain_ioc",
    "compare_samples",
    "get_evidence_cluster",
    "get_reproducible_novelty",
    "get_threatdrop_case",
    "get_takedown_status",
    "list_catalogue_families",
    "get_catalogue_family",
    "get_catalogue_specimen",
    "search_catalogue",
    "recent_catalogue_specimens",
    "whoami",
)


def _decorated_tool_names() -> tuple[str, ...]:
    """Return MCP tool names from the source decorators without importing a live service."""
    tree = ast.parse((_PACKAGE_ROOT / "src/blackdome_mcp/server.py").read_text())
    names = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if any(
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and isinstance(decorator.func.value, ast.Name)
            and decorator.func.value.id == "mcp"
            and decorator.func.attr == "tool"
            for decorator in node.decorator_list
        ):
            names.append(node.name)
    return tuple(names)


def _readme_tool_names() -> tuple[str, ...]:
    readme = (_PACKAGE_ROOT / "README.md").read_text()
    tools_section = readme.split("## Available Tools", 1)[1].split("## Example Prompts", 1)[0]
    return tuple(re.findall(r"^\| `([^`]+)` \|", tools_section, flags=re.MULTILINE))


def test_release_metadata_and_public_documentation_share_one_immutable_version():
    """A version bump must update every source-of-truth a registry consumer can see."""
    pyproject = tomllib.loads((_PACKAGE_ROOT / "pyproject.toml").read_text())
    manifest = json.loads((_PACKAGE_ROOT / "server.json").read_text())
    lock = tomllib.loads((_PACKAGE_ROOT / "uv.lock").read_text())
    package_lock = next(package for package in lock["package"] if package["name"] == "blackdome-mcp")

    assert pyproject["project"]["name"] == "blackdome-mcp"
    assert pyproject["project"]["version"] == _RELEASE_VERSION
    assert "mcp[cli]>=1.30.0,<2.0.0" in pyproject["project"]["dependencies"]
    assert "tomli>=2.0.0; python_version < '3.11'" in pyproject["project"]["optional-dependencies"]["test"]
    assert re.search(
        rf'^__version__ = "{re.escape(_RELEASE_VERSION)}"$',
        (_PACKAGE_ROOT / "src/blackdome_mcp/__init__.py").read_text(),
        flags=re.MULTILINE,
    )
    assert manifest["name"] == _CANONICAL_SERVER_NAME
    assert manifest["version"] == _RELEASE_VERSION
    assert manifest["packages"] == [
        {
            **manifest["packages"][0],
            "identifier": "blackdome-mcp",
            "version": _RELEASE_VERSION,
        }
    ]
    assert package_lock["version"] == _RELEASE_VERSION

    readme = (_PACKAGE_ROOT / "README.md").read_text()
    assert f"Canonical MCP server name: `{_CANONICAL_SERVER_NAME}`" in readme
    assert f"Package version: `{_RELEASE_VERSION}`" in readme


def test_mcp_initialize_advertises_the_canonical_package_version():
    """Initialize must identify the BlackDome package version, not the FastMCP framework."""
    initialization = server.mcp._mcp_server.create_initialization_options()

    assert initialization.server_name == "BlackDome"
    assert initialization.server_version == _RELEASE_VERSION


def test_release_tool_contract_has_exactly_29_source_and_documented_tools():
    """The immutable 0.5.6 release must not gain, lose, or rename a tool."""
    assert _decorated_tool_names() == _RELEASE_TOOL_NAMES
    assert _readme_tool_names() == _README_TOOL_NAMES
    assert set(_README_TOOL_NAMES) == set(_RELEASE_TOOL_NAMES)
    assert len(_RELEASE_TOOL_NAMES) == 29


def _run_release_artifact_gate(
    *args: str, environment: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    process_environment = os.environ.copy()
    if environment:
        process_environment.update(environment)
    return subprocess.run(
        [sys.executable, str(_RELEASE_GATE_SCRIPT), *args],
        cwd=_PACKAGE_ROOT,
        text=True,
        capture_output=True,
        env=process_environment,
        check=False,
    )


@pytest.mark.skipif(
    os.environ.get("BLACKDOME_RUN_RELEASE_ARTIFACT_GATE") != "1",
    reason="set BLACKDOME_RUN_RELEASE_ARTIFACT_GATE=1 to run the built-artifact release gate",
)
def test_release_artifact_gate_builds_and_smoke_tests_the_distributions(tmp_path):
    """A broken wheel, sdist, entry point, or tool registration must block release."""
    completed = _run_release_artifact_gate(environment={"TMPDIR": str(tmp_path)})
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "release artifact gate passed" in completed.stdout
    assert not list(tmp_path.glob("blackdome-mcp-release-*"))


@pytest.mark.skipif(
    os.environ.get("BLACKDOME_RUN_MCP_FLOOR_SMOKE") != "1",
    reason="set BLACKDOME_RUN_MCP_FLOOR_SMOKE=1 to smoke the supported MCP floor",
)
def test_lowest_supported_mcp_runs_the_real_hosted_flow():
    """A floor that redirects or breaks the hosted MCP flow is not supported."""
    completed = _run_release_artifact_gate("--mcp-version", "1.30.0")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "mcp=1.30.0" in completed.stdout
    assert "hosted_flow=ok" in completed.stdout


@contextmanager
def mock_api(handler):
    """Patch server.httpx.AsyncClient to use a MockTransport with `handler`.

    `handler(request) -> httpx.Response`. The captured requests are also
    appended to a list yielded to the caller for assertions.
    """
    captured = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return handler(request)

    transport = httpx.MockTransport(_handler)
    real_client = server.httpx.AsyncClient

    def _factory(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    server.httpx.AsyncClient = _factory
    try:
        yield captured
    finally:
        server.httpx.AsyncClient = real_client


def json_response(payload, status=200):
    return httpx.Response(status, json=payload)


# ---------------------------------------------------------------------------
# URL + params construction
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lookup_builds_correct_url():
    def handler(request):
        return json_response({"ip": "1.2.3.4", "total_events": 1})

    with mock_api(handler) as captured:
        await server.lookup_attacker_ip("1.2.3.4")

    assert str(captured[0].url) == f"{server.BASE_URL}/api/blackdome/lookup/1.2.3.4"
    assert captured[0].method == "GET"


@pytest.mark.asyncio
async def test_top_attackers_params():
    def handler(request):
        return json_response({"items": [], "count": 0})

    with mock_api(handler) as captured:
        await server.top_attackers(days=14, limit=3)

    url = captured[0].url
    assert url.path == "/api/blackdome/top-attackers"
    assert url.params["days"] == "14"
    assert url.params["limit"] == "3"


@pytest.mark.asyncio
async def test_attack_map_enforces_min_limit_10():
    def handler(request):
        return json_response({"events": []})

    with mock_api(handler) as captured:
        await server.attack_map(limit=3)  # below min -> clamped to 10

    assert captured[0].url.params["limit"] == "10"


@pytest.mark.asyncio
async def test_attack_heatmap_enforces_min_limit_5():
    def handler(request):
        return json_response({"countries": []})

    with mock_api(handler) as captured:
        await server.attack_heatmap(limit=2)  # below min -> clamped to 5

    assert captured[0].url.params["limit"] == "5"


@pytest.mark.asyncio
async def test_recent_iocs_uses_public_path():
    def handler(request):
        return json_response({"total": 0, "iocs": []})

    with mock_api(handler) as captured:
        await server.recent_iocs(ioc_type="sha256", limit=3)

    url = captured[0].url
    # MUST be the redacted public preview, NOT the keyed /iocs feeds
    assert url.path == "/api/blackdome/iocs/public"
    assert url.params["ioc_type"] == "sha256"
    assert url.params["limit"] == "3"


@pytest.mark.asyncio
async def test_ioc_trends_path():
    def handler(request):
        return json_response({"period_days": 7})

    with mock_api(handler) as captured:
        await server.ioc_trends(days=7)

    assert captured[0].url.path == "/api/blackdome/iocs/public/trends"
    assert captured[0].url.params["days"] == "7"


@pytest.mark.asyncio
async def test_search_credentials_keyed_path():
    def handler(request):
        return json_response({"credentials": [], "total": 0})

    with mock_api(handler) as captured:
        await server.search_credentials(username="root", protocol="ssh")

    url = captured[0].url
    assert url.path == "/api/v1/blackdome/credentials/search"
    assert url.params["username"] == "root"
    assert url.params["protocol"] == "ssh"


@pytest.mark.asyncio
async def test_list_payloads_list_vs_detail():
    def handler(request):
        return json_response({"ok": True})

    with mock_api(handler) as captured:
        await server.list_payloads()  # list mode
        await server.list_payloads(sha256="abc123")  # detail mode

    assert captured[0].url.path == "/api/v1/blackdome/payloads"
    assert captured[1].url.path == "/api/v1/blackdome/payloads/abc123"


@pytest.mark.asyncio
async def test_get_actor_list_vs_sessions():
    def handler(request):
        return json_response({"items": [], "count": 0})

    with mock_api(handler) as captured:
        await server.get_actor()  # list mode
        await server.get_actor(actor_id="deadbeef")  # sessions mode

    assert captured[0].url.path == "/api/v1/blackdome/actors"
    assert captured[1].url.path == "/api/v1/blackdome/actors/deadbeef/sessions"


@pytest.mark.asyncio
async def test_whoami_path():
    def handler(request):
        return json_response({"slug": "demo", "plan": "intel_community"})

    with mock_api(handler) as captured:
        await server.whoami()

    assert captured[0].url.path == "/api/v1/blackdome/me"


# ---------------------------------------------------------------------------
# Password masking (the critical security requirement)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lookup_masks_plaintext_passwords():
    leaky = {
        "ip": "176.65.139.56",
        "total_events": 492,
        "credentials_attempted": [
            {"username": "admin", "password": "admin", "protocol": "ssh", "attempt_count": 163},
            {"username": "root", "password": "p@ssw0rd123", "protocol": "ssh", "attempt_count": 9},
        ],
    }

    def handler(request):
        return json_response(leaky)

    with mock_api(handler):
        out = await server.lookup_attacker_ip("176.65.139.56")

    parsed = json.loads(out)
    passwords = [c["password"] for c in parsed["credentials_attempted"]]
    assert passwords == ["********", "********"]
    # usernames / protocol metadata preserved
    assert parsed["credentials_attempted"][0]["username"] == "admin"
    assert parsed["credentials_attempted"][0]["protocol"] == "ssh"
    # raw plaintext must not appear anywhere in the output
    assert "p@ssw0rd123" not in out
    assert '"password": "admin"' not in out


@pytest.mark.asyncio
async def test_search_credentials_does_not_mask_plaintext():
    # The PAID tool intentionally returns plaintext (password_plain).
    paid = {
        "credentials": [
            {"username": "admin", "password_plain": "admin", "password_hash": "8c69", "protocol": "ssh"},
        ],
        "total": 1,
    }

    def handler(request):
        return json_response(paid)

    with mock_api(handler):
        out = await server.search_credentials(username="admin")

    parsed = json.loads(out)
    assert parsed["credentials"][0]["password_plain"] == "admin"


# ---------------------------------------------------------------------------
# export_iocs format branch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_export_iocs_csv_returns_raw_text():
    csv_body = "ioc_type,ioc_value,confidence\nsha256,88ede6,90\n"

    def handler(request):
        assert request.url.path == "/api/v1/blackdome/threat-intel/feed/csv"
        # Accept header should request text/csv on the csv branch
        assert request.headers["accept"] == "text/csv"
        return httpx.Response(200, text=csv_body, headers={"content-type": "text/csv"})

    with mock_api(handler):
        out = await server.export_iocs(fmt="csv")

    assert out == csv_body  # raw text body returned verbatim
    assert out.startswith("ioc_type,ioc_value,confidence")


@pytest.mark.asyncio
async def test_export_iocs_stix_returns_bundle_json():
    bundle = {"type": "bundle", "id": "bundle--blackdome-20260610003925", "objects": []}

    def handler(request):
        assert request.url.path == "/api/v1/blackdome/threat-intel/feed/stix"
        assert request.headers["accept"] == "application/json"
        return json_response(bundle)

    with mock_api(handler):
        out = await server.export_iocs(fmt="stix")

    parsed = json.loads(out)
    assert parsed["type"] == "bundle"
    assert "objects" in parsed


@pytest.mark.asyncio
async def test_export_iocs_json_returns_flat_feed():
    feed = {"feed": "blackdome-threat-intel", "count": 0, "iocs": []}

    def handler(request):
        assert request.url.path == "/api/v1/blackdome/threat-intel/feed/json"
        return json_response(feed)

    with mock_api(handler):
        out = await server.export_iocs(fmt="json")

    parsed = json.loads(out)
    assert parsed["feed"] == "blackdome-threat-intel"
    assert "iocs" in parsed


@pytest.mark.asyncio
async def test_export_iocs_rejects_bad_format():
    out = await server.export_iocs(fmt="xml")
    assert "Invalid fmt" in out


@pytest.mark.asyncio
async def test_export_iocs_default_params():
    def handler(request):
        return json_response({"feed": "x", "iocs": []})

    with mock_api(handler) as captured:
        await server.export_iocs(fmt="json")

    params = captured[0].url.params
    assert params["min_confidence"] == "50"  # documented default
    assert params["min_severity"] == "medium"
    assert params["days"] == "30"


# ---------------------------------------------------------------------------
# Error mapping
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_format_error_401():
    def handler(request):
        return json_response({"detail": "Missing or invalid API key"}, status=401)

    with mock_api(handler):
        out = await server.search_credentials(username="root")

    assert "401" in out
    assert "API key" in out
    assert "pricing" in out


@pytest.mark.asyncio
async def test_format_error_403():
    def handler(request):
        return json_response(
            {"detail": "STIX export requires Pro or Enterprise Threat Intel access."},
            status=403,
        )

    with mock_api(handler):
        out = await server.export_iocs(fmt="stix")

    assert "403" in out
    assert "plan" in out.lower()


@pytest.mark.asyncio
async def test_format_error_429():
    def handler(request):
        return httpx.Response(429, json={"detail": "rate limited"}, headers={"Retry-After": "30"})

    with mock_api(handler):
        out = await server.top_attackers()

    assert "429" in out
    assert "30" in out
    assert "Rate limited" in out


@pytest.mark.asyncio
async def test_rate_limit_message_names_the_plan_limit_and_gives_a_retry_time_only_when_sent():
    sentence = "Daily request limit reached: Threat Intel Pro allows 5000 requests a day."

    def daily(request):                      # the daily limit sends no Retry-After
        return httpx.Response(429, json={"detail": sentence})

    with mock_api(daily):
        out = await server.top_attackers()
    assert out == f"Rate limited (429): {sentence}"
    assert "?" not in out and "Retry after" not in out

    def per_minute(request):
        return httpx.Response(429, json={"detail": "Rate limit reached: BlackDome Free allows 60 requests a minute."},
                              headers={"Retry-After": "31"})

    with mock_api(per_minute):
        out = await server.top_attackers()
    assert out == "Rate limited (429): Rate limit reached: BlackDome Free allows 60 requests a minute. Retry after 31 seconds."


@pytest.mark.asyncio
@pytest.mark.parametrize("headers,expected", [
    ({}, "Rate limited (429): the request limit of your plan is reached."),
    ({"Retry-After": "31"}, "Rate limited (429): the request limit of your plan is reached. Retry after 31 seconds."),
    ({"Retry-After": "soon"}, "Rate limited (429): the request limit of your plan is reached."),
])
async def test_customer_intelligence_and_catalogue_tools_never_say_retry_after_question_mark(headers, expected):
    def handler(request):
        return httpx.Response(429, json={"detail": "SERVER_DETAIL_SENTINEL"}, headers=headers)

    with mock_api(handler):
        explained = await server.explain_ioc("ip", "192.0.2.7")
        families = await server.list_catalogue_families()
    for out in (explained, families):
        assert out == expected
        assert "?" not in out and "SERVER_DETAIL_SENTINEL" not in out      # no server text on this path


@pytest.mark.asyncio
@pytest.mark.parametrize("detail,says,not_plan", [
    ("API key has expired", "this API key has expired", True),
    ("Tenant account is inactive", "this BlackDome account is inactive", True),
    ("Insufficient scope: requires 'read'", "does not have the scope", True),
    ("This endpoint needs a Threat Intel plan (Analyst or Pro). Current plan: threatdrop_pro",
     "list_payloads needs Threat Intel Analyst (US$99 a month, 14-day free trial) or higher", False),
    ("Feature 'api_access' requires a higher plan. Current plan: free", "Your plan does not include list_payloads.", False),
])
async def test_access_denied_names_the_real_cause(detail, says, not_plan):
    def handler(request):
        return httpx.Response(403, json={"detail": detail})

    with mock_api(handler):
        out = await server.list_payloads()
    assert out.startswith("Access denied (403): ") and says in out and out.endswith(f"Server said: {detail}")
    assert ("plan does not include" not in out) == not_plan


def test_every_gated_tool_description_names_a_plan_on_sale_or_says_none_does():
    """What an assistant reads must let it tell the user which plan to buy (or that none is on sale)."""
    import asyncio

    tools = {tool.name: (tool.description or "") for tool in asyncio.run(server.mcp.list_tools())}
    expect = {
        "list_payloads": "Threat Intel Analyst or Pro", "get_actor": "Threat Intel Analyst or Pro",
        "explain_ioc": "Threat Intel Analyst or Pro",
        "search_credentials": "Credential Intelligence", "credential_stats": "Credential Intelligence",
        "list_detonations": "Threat Intel Pro", "get_detonation_report": "Threat Intel Pro",
        "get_artifact": "Threat Intel Pro",
        "list_notable_sessions": "Threat Intel Analyst or Pro", "get_session_transcript": "no plan on sale includes",
    }
    for name, phrase in expect.items():
        assert phrase in tools[name], (name, tools[name][:160])
    everything = " ".join(tools.values())
    assert "pilot" not in everything.lower() and "or higher" not in everything and "paid: api_access" not in everything


@pytest.mark.asyncio
async def test_an_error_page_from_a_proxy_is_not_pasted_into_the_result():
    page = "<html>" + "<p>upstream timed out</p>\n" * 400 + "</html>"

    def handler(request):
        return httpx.Response(502, text=page)

    with mock_api(handler):
        out = await server.top_attackers()
    assert out.startswith("API error 502: ")
    assert len(out) <= len("API error 502: ") + 300 and "\n" not in out


# ---------------------------------------------------------------------------
# Headers — keyless omits Authorization
# ---------------------------------------------------------------------------


def test_headers_omits_authorization_when_keyless(monkeypatch):
    monkeypatch.setattr(server, "API_KEY", "")
    headers = server._headers()
    assert "Authorization" not in headers
    assert headers["Accept"] == "application/json"


def test_headers_includes_bearer_when_key_set(monkeypatch):
    monkeypatch.setattr(server, "API_KEY", "bd_testkey")
    headers = server._headers()
    assert headers["Authorization"] == "Bearer bd_testkey"
    assert headers["Accept"] == "application/json"


# ---------------------------------------------------------------------------
# Paid intel tools
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_notable_sessions_builds_params_and_clamps_limit():
    def handler(request):
        return json_response({"sessions": [], "count": 0})

    with mock_api(handler) as captured:
        await server.list_notable_sessions(
            min_commands=4,
            since="2026-06-01T00:00:00Z",
            service="ssh",
            technique="T1059",
            human_likely=True,
            actor_id="actor-1",
            limit=999,
        )

    url = captured[0].url
    assert url.path == "/api/v1/blackdome/intel/sessions"
    assert url.params["min_commands"] == "4"
    assert url.params["since"] == "2026-06-01T00:00:00Z"
    assert url.params["service"] == "ssh"
    assert url.params["technique"] == "T1059"
    assert url.params["human_likely"] == "true"
    assert url.params["actor_id"] == "actor-1"
    assert url.params["limit"] == "100"


@pytest.mark.asyncio
async def test_get_session_transcript_quotes_path_and_clamps_limit():
    def handler(request):
        return json_response(
            {
                "session": {"session_id": "sess/with space", "persona_stage": "Curious"},
                "steps": [
                    {
                        "seq": 1,
                        "command": "id",
                        "output_preview": "uid=0",
                        "exit_code": 0,
                        "cwd": "/tmp",
                        "techniques": ["T1059"],
                    }
                ],
                "total_steps": 1,
                "truncated": False,
            }
        )

    # A value that is not a plain id never reaches a path (D6: the hosted server calls the API on loopback).
    with mock_api(handler) as captured:
        refused = await server.get_session_transcript("sess/with space", limit=5000, offset=7)
    assert refused == "Invalid request parameters." and captured == []

    with mock_api(handler) as captured:
        await server.get_session_transcript("acc23b6930b2405b:391b7394", limit=5000, offset=7)

    url = captured[0].url
    assert (
        url.raw_path.decode()
        == "/api/v1/blackdome/intel/sessions/acc23b6930b2405b%3A391b7394/transcript?limit=1000&offset=7"
    )
    assert url.params["limit"] == "1000"
    assert url.params["offset"] == "7"


@pytest.mark.asyncio
async def test_list_detonations_builds_params_and_clamps_limit():
    def handler(request):
        return json_response({"detonations": [], "count": 0})

    with mock_api(handler) as captured:
        await server.list_detonations(
            verdict="malware",
            vm_type="linux",
            sha256="a" * 64,
            since="2026-06-01T00:00:00Z",
            limit=500,
        )

    url = captured[0].url
    assert url.path == "/api/v1/blackdome/intel/detonations"
    assert url.params["verdict"] == "malware"
    assert url.params["vm_type"] == "linux"
    assert url.params["sha256"] == "a" * 64
    assert url.params["since"] == "2026-06-01T00:00:00Z"
    assert url.params["limit"] == "100"


@pytest.mark.asyncio
async def test_get_detonation_report_quotes_path():
    def handler(request):
        return json_response(
            {
                "detonation_id": "det/with space",
                "sha256": "b" * 64,
                "verdict": "malware",
                "report_available": True,
                "report_body": {"behavior": []},
            }
        )

    with mock_api(handler) as captured:
        refused = await server.get_detonation_report("det/with space")
    assert refused == "Invalid request parameters." and captured == []

    with mock_api(handler) as captured:
        await server.get_detonation_report("job:0f96a06e")

    assert captured[0].url.raw_path.decode() == "/api/v1/blackdome/intel/detonations/job%3A0f96a06e"


@pytest.mark.asyncio
async def test_get_artifact_quotes_path_and_does_not_return_transcript_fields():
    def handler(request):
        assert "/transcript" not in request.url.path
        return json_response(
            {
                "artifact": {
                    "sha256": "c/with space",
                    "magika_label": "ELF",
                    "session_id": "sess-1",
                    "actor_id": "actor-1",
                },
                "detonation": {"detonation_id": "det-1", "verdict": "malware"},
                "iocs": [],
                "dropped_by_session": {
                    "session_id": "sess-1",
                    "actor_id": "actor-1",
                    "first_ts": "2026-06-01T00:00:00Z",
                    "last_ts": "2026-06-01T00:01:00Z",
                    "command_count": 4,
                },
            }
        )

    with mock_api(handler) as captured:
        refused = await server.get_artifact("c/with space")
    assert refused == "Invalid request parameters." and captured == []

    with mock_api(handler) as captured:
        out = await server.get_artifact("c" * 64)

    assert captured[0].url.raw_path.decode() == "/api/v1/blackdome/intel/artifacts/" + "c" * 64
    assert '"command":' not in out
    assert '"output_preview":' not in out


# ---------------------------------------------------------------------------
# Customer Intelligence tools (read-only JSON-body operations)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_customer_intelligence_tools_use_read_only_json_posts_and_request_key():
    """Changing a POST route/body/key would misdirect a customer intelligence query."""

    def handler(request):
        return json_response({"ok": True})

    reset = server.set_request_api_key("customer-key")
    try:
        with mock_api(handler) as captured:
            await server.explain_ioc("ip", "1.2.3.4")
            await server.compare_samples("a" * 64, "b" * 64)
            await server.get_evidence_cluster("domain", "example.test", depth=2, max_nodes=4, max_edges=5, max_evidence=6)
            await server.get_reproducible_novelty("url", "https://example.test/path")
    finally:
        server._REQUEST_API_KEY.reset(reset)

    expected = [
        ("/api/v1/blackdome/intelligence/ioc/explain", {"indicator_type": "ip", "value": "1.2.3.4"}),
        ("/api/v1/blackdome/intelligence/samples/compare", {"left_sha256": "a" * 64, "right_sha256": "b" * 64}),
        ("/api/v1/blackdome/intelligence/genome/cluster", {"entity_kind": "domain", "value": "example.test", "depth": 2, "max_nodes": 4, "max_edges": 5, "max_evidence": 6}),
        ("/api/v1/blackdome/intelligence/genome/novelty", {"entity_kind": "url", "value": "https://example.test/path"}),
    ]
    assert len(captured) == len(expected)
    for request, (path, body) in zip(captured, expected, strict=True):
        assert request.method == "POST"
        assert request.url.path == path
        assert request.headers["Authorization"] == "Bearer customer-key"
        assert json.loads(request.content) == body


@pytest.mark.asyncio
async def test_threatdrop_tools_use_account_bound_summary_path_without_selector():
    """Changing the account-bound summary path or adding a selector would break tenant isolation."""

    def handler(request):
        return json_response({"id": 42, "verdict": "malicious", "counts": {}, "takedown_progress": {}})

    reset = server.set_request_api_key("customer-key")
    try:
        with mock_api(handler) as captured:
            await server.get_threatdrop_case(42)
            await server.get_takedown_status(42)
    finally:
        server._REQUEST_API_KEY.reset(reset)

    assert len(captured) == 2
    for request in captured:
        assert request.method == "GET"
        assert request.url.path == "/api/v1/blackdome/threatdrop/submissions/42/mcp-summary"
        assert not request.url.params
        assert request.headers["Authorization"] == "Bearer customer-key"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool", "args", "secret"),
    [
        ("explain_ioc", ("ip", " 1.2.3.4"), "1.2.3.4"),
        ("explain_ioc", ("url", "https://user:secret@example.test/"), "secret"),
        ("compare_samples", ("A" * 64, "b" * 64), "A" * 64),
        ("get_evidence_cluster", ("domain", "bad domain"), "bad domain"),
        ("get_reproducible_novelty", ("url", "ftp://example.test/"), "ftp://example.test"),
        ("get_threatdrop_case", (True,), "True"),
        ("get_takedown_status", ("42",), "42"),
    ],
)
async def test_customer_intelligence_invalid_input_does_not_call_http(tool, args, secret):
    """Removing strict local validation would send unsafe or malformed selectors to the API."""

    def handler(request):
        pytest.fail(f"unexpected HTTP request: {request.url}")

    with mock_api(handler) as captured:
        out = await getattr(server, tool)(*args)

    assert captured == []
    assert "Invalid request parameters." in out
    assert secret not in out


@pytest.mark.asyncio
async def test_customer_intelligence_rejects_non_integer_cluster_bounds_without_http():
    """Changing exact-integer validation would admit bool, floats, or numeric strings."""

    def handler(request):
        pytest.fail(f"unexpected HTTP request: {request.url}")

    invalid = [True, 1.0, "1"]
    with mock_api(handler) as captured:
        for value in invalid:
            out = await server.get_evidence_cluster("ip", "1.2.3.4", depth=value)
            assert "Invalid request parameters." in out
    assert captured == []


@pytest.mark.asyncio
async def test_customer_intelligence_clamps_cluster_bounds_to_product_caps():
    """Removing caps could ask the service for an unbounded graph response."""

    def handler(request):
        return json_response({"nodes": [], "edges": [], "evidence": []})

    with mock_api(handler) as captured:
        await server.get_evidence_cluster("ip", "1.2.3.4", depth=2, max_nodes=999, max_edges=999, max_evidence=999)

    assert json.loads(captured[0].content) == {
        "entity_kind": "ip",
        "value": "1.2.3.4",
        "depth": 2,
        "max_nodes": 100,
        "max_edges": 200,
        "max_evidence": 100,
    }


@pytest.mark.asyncio
async def test_takedown_status_returns_only_the_approved_case_subset():
    """Returning the original case would leak email and arbitrary analysis to MCP callers."""

    def handler(request):
        return json_response(
            {
                "id": 42,
                "message_id": "mail-42",
                "received_at": "2026-08-31T00:00:00Z",
                "verdict": "malicious",
                "confidence": 91,
                "risk_score": 88,
                "threat_level": "high",
                "detonation_status": "complete",
                "analysis_complete": True,
                "quarantined": False,
                "counts": {"urls_extracted": 2},
                "takedown_progress": {
                    "reports_total": 1,
                    "reports_sent": 1,
                    "sent_at": "2026-08-31T00:01:00Z",
                    "provider_reply": {"state": "acknowledged", "count": 1, "last_at": "2026-08-31T00:02:00Z"},
                    "outcome": {"state": "provider_confirmed", "evidence_level": "provider_confirmation", "decided_at": "2026-08-31T00:03:00Z", "last_checked_at": "2026-08-31T00:04:00Z"},
                    "timeline": [],
                },
                "submitter_email": "customer@example.test",
                "analysis_reasoning": "unrelated prose",
                "normalized_email": {"body": "secret body"},
            }
        )

    with mock_api(handler):
        out = await server.get_takedown_status(42)

    assert json.loads(out) == {
        "submission": {"id": 42, "message_id": "mail-42", "received_at": "2026-08-31T00:00:00Z"},
        "case_state": {
            "verdict": "malicious",
            "confidence": 91,
            "risk_score": 88,
            "threat_level": "high",
            "detonation_status": "complete",
            "analysis_complete": True,
            "quarantined": False,
        },
        "counts": {"urls_extracted": 2},
        "takedown_progress": {
            "reports_total": 1,
            "reports_sent": 1,
            "sent_at": "2026-08-31T00:01:00Z",
            "provider_reply": {"state": "acknowledged", "count": 1, "last_at": "2026-08-31T00:02:00Z"},
            "outcome": {"state": "provider_confirmed", "evidence_level": "provider_confirmation", "decided_at": "2026-08-31T00:03:00Z", "last_checked_at": "2026-08-31T00:04:00Z"},
            "timeline": [],
        },
    }


@pytest.mark.asyncio
async def test_takedown_status_drops_unknown_nested_email_evidence_and_outbound_fields():
    """Removing a nested allowlist could leak provider mail or evidence through an approved parent."""

    def handler(request):
        return json_response(
            {
                "id": 42,
                "counts": {
                    "urls_extracted": 2,
                    "urls_detonated": 1,
                    "abuse_reports_sent": 1,
                    "phone_reports_sent": 0,
                    "email_body": "secret body",
                    "evidence": {"raw": "do not expose"},
                },
                "takedown_progress": {
                    "reports_total": 3,
                    "reports_sent": 2,
                    "sent_at": "2026-08-31T00:01:00Z",
                    "provider_reply": {
                        "state": "actioned",
                        "count": 2,
                        "last_at": "2026-08-31T00:02:00Z",
                        "email_body": "provider mail",
                        "credentials": {"token": "secret"},
                    },
                    "outcome": {
                        "state": "provider_confirmed",
                        "evidence_level": "provider_confirmation",
                        "decided_at": "2026-08-31T00:03:00Z",
                        "last_checked_at": "2026-08-31T00:04:00Z",
                        "analysis_prose": "arbitrary text",
                    },
                    "timeline": [
                        {
                            "event": "provider_reply",
                            "occurred_at": "2026-08-31T00:02:00Z",
                            "summary": "Provider confirmed action.",
                            "state": "actioned",
                            "provider": "Example Provider",
                            "outbound_mail": "raw message",
                            "evidence": {"mail": "secret"},
                        },
                        {"event": "provider_reply", "email_body": "incomplete"},
                    ],
                    "outbound_mail": "raw message",
                },
            }
        )

    with mock_api(handler):
        out = await server.get_takedown_status(42)

    parsed = json.loads(out)
    assert parsed["counts"] == {
        "urls_extracted": 2,
        "urls_detonated": 1,
        "abuse_reports_sent": 1,
        "phone_reports_sent": 0,
    }
    assert parsed["takedown_progress"] == {
        "reports_total": 3,
        "reports_sent": 2,
        "sent_at": "2026-08-31T00:01:00Z",
        "provider_reply": {"state": "actioned", "count": 2, "last_at": "2026-08-31T00:02:00Z"},
        "outcome": {"state": "provider_confirmed", "evidence_level": "provider_confirmation", "decided_at": "2026-08-31T00:03:00Z", "last_checked_at": "2026-08-31T00:04:00Z"},
        "timeline": [{"event": "provider_reply", "occurred_at": "2026-08-31T00:02:00Z", "summary": "Provider confirmed action.", "state": "actioned", "provider": "Example Provider"}],
    }
    assert "secret body" not in out
    assert "provider mail" not in out
    assert "raw message" not in out


@pytest.mark.asyncio
@pytest.mark.parametrize("hostile_value", [{"nested": "secret"}, ["nested", "secret"]])
async def test_takedown_status_drops_object_and_list_values_for_every_approved_scalar_leaf(hostile_value):
    """Permitting containers under approved leaves would re-open the filtered response boundary."""

    def handler(request):
        return json_response(
            {
                "id": hostile_value,
                "message_id": hostile_value,
                "received_at": hostile_value,
                "verdict": hostile_value,
                "confidence": hostile_value,
                "risk_score": hostile_value,
                "threat_level": hostile_value,
                "detonation_status": hostile_value,
                "analysis_complete": hostile_value,
                "quarantined": hostile_value,
            }
        )

    with mock_api(handler):
        out = await server.get_takedown_status(42)

    parsed = json.loads(out)
    assert parsed["submission"] == {}
    assert parsed["case_state"] == {}
    assert "secret" not in out


@pytest.mark.asyncio
async def test_takedown_status_drops_boolean_values_for_integer_submission_and_case_leaves():
    """Treating bool as int would allow malformed identity or score values through the response."""

    def handler(request):
        return json_response(
            {
                "id": True,
                "message_id": "mail-42",
                "received_at": "2026-08-31T00:00:00Z",
                "verdict": "malicious",
                "confidence": True,
                "risk_score": False,
                "threat_level": "high",
                "detonation_status": "complete",
                "analysis_complete": True,
                "quarantined": False,
            }
        )

    with mock_api(handler):
        out = await server.get_takedown_status(42)

    assert json.loads(out) == {
        "submission": {"message_id": "mail-42", "received_at": "2026-08-31T00:00:00Z"},
        "case_state": {
            "verdict": "malicious",
            "threat_level": "high",
            "detonation_status": "complete",
            "analysis_complete": True,
            "quarantined": False,
        },
        "counts": {},
        "takedown_progress": {},
    }


@pytest.mark.asyncio
async def test_threatdrop_mcp_tools_request_and_enforce_bounded_case_summaries():
    """Changing either tool to fetch a full case could expose a case-sized payload."""

    def handler(request):
        return json_response(
            {
                "submission": {"id": 42, "message_id": "message-42"},
                "case_state": {"verdict": "phishing", "confidence": 90},
                "counts": {"urls_extracted": 21},
                "detonations": [
                    {"detonation_id": f"det-{number}", "verdict": "phishing"}
                    for number in range(11)
                ],
                "attachments": [
                    {"attachment_id": number, "verdict": "malicious"}
                    for number in range(11)
                ],
                "takedown_progress": {
                    "timeline": [
                        {
                            "event": "provider_reply",
                            "occurred_at": f"2026-08-31T01:{number:02d}:00Z",
                            "summary": "Provider replied.",
                            "raw_email": "SENTINEL_SECRET",
                        }
                        for number in range(21)
                    ]
                },
                "collection_meta": {
                    "detonations": {"returned": 11, "total": 50, "truncated": True},
                    "attachments": {"returned": 11, "total": 30, "truncated": True},
                    "takedown_timeline": {"returned": 21, "total": 99, "truncated": True},
                },
                "evidence_report": {"raw_email": "SENTINEL_SECRET"},
            }
        )

    with mock_api(handler) as captured:
        case_out = json.loads(await server.get_threatdrop_case(42))
        status_out = json.loads(await server.get_takedown_status(42))

    assert [request.url.path for request in captured] == [
        "/api/v1/blackdome/threatdrop/submissions/42/mcp-summary",
        "/api/v1/blackdome/threatdrop/submissions/42/mcp-summary",
    ]
    for payload in (case_out, status_out):
        assert payload["collection_meta"] == {
            "detonations": {"returned": 10, "total": 50, "truncated": True},
            "attachments": {"returned": 10, "total": 30, "truncated": True},
            "takedown_timeline": {"returned": 20, "total": 99, "truncated": True},
        }
        assert len(payload["detonations"]) == 10
        assert len(payload["attachments"]) == 10
        assert len(payload["takedown_progress"]["timeline"]) == 20
        assert "SENTINEL_SECRET" not in json.dumps(payload)


@pytest.mark.asyncio
async def test_threatdrop_mcp_case_output_is_bounded_with_long_adversarial_scalars():
    """Removing scalar limits would make a nominally capped response arbitrarily large."""
    huge_secret = "SENTINEL_SECRET_" + ("x" * 20_000)
    huge_timestamp = "2026-08-31T01:00:00." + ("1" * 20_000) + "Z"

    def handler(request):
        return json_response(
            {
                "submission": {"id": 42, "message_id": huge_secret},
                "case_state": {"verdict": huge_secret},
                "detonations": [
                    {"detonation_id": f"det-{number}", "verdict": huge_secret}
                    for number in range(11)
                ],
                "attachments": [
                    {"attachment_id": number, "content_type": huge_secret}
                    for number in range(11)
                ],
                "takedown_progress": {
                    "timeline": [
                        {
                            "event": "provider_reply",
                            "occurred_at": huge_timestamp if number == 0 else f"2026-08-31T01:{number:02d}:00Z",
                            "summary": huge_secret,
                        }
                        for number in range(21)
                    ]
                },
            }
        )

    with mock_api(handler):
        output = await server.get_threatdrop_case(42)

    parsed = json.loads(output)
    assert len(parsed["detonations"]) == 10
    assert len(parsed["attachments"]) == 10
    assert len(parsed["takedown_progress"]["timeline"]) == 20
    assert len(output) < 20_000
    assert "SENTINEL_SECRET" not in output


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 429, 503])
async def test_customer_intelligence_errors_remain_explicit_without_echoing_selector(status):
    """Using the generic API error formatter could echo a secret-bearing URL from a response."""

    secret_url = "https://user:very-secret@example.test/"

    def handler(request):
        return json_response({"detail": secret_url}, status=status)

    with mock_api(handler):
        out = await server.explain_ioc("url", "https://example.test/",)

    assert str(status) in out or status == 503
    assert "very-secret" not in out
    assert secret_url not in out


# ---------------------------------------------------------------------------
# Specimen catalogue tools (read-only; selectors only in JSON bodies)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_catalogue_tools_use_their_routes_bodies_and_request_key():
    """Changing a catalogue route, moving a selector into a URL or dropping the key would misdirect the read."""

    def handler(request):
        return json_response({"schema": "specimen-catalogue-v1"})

    reset = server.set_request_api_key("customer-key")
    try:
        with mock_api(handler) as captured:
            await server.list_catalogue_families(limit=10, offset=20)
            await server.get_catalogue_family("mozi-007ba229e43c", member_limit=5, member_offset=10)
            await server.get_catalogue_specimen("a" * 64)
            await server.search_catalogue("pool.supportxmr.com", limit=7)
            await server.recent_catalogue_specimens(limit=3, kind="program")
            await server.recent_catalogue_specimens()
    finally:
        server._REQUEST_API_KEY.reset(reset)

    base = "/api/v1/blackdome/intelligence/catalogue"
    expected = [
        ("GET", base + "/families", {"limit": "10", "offset": "20"}, None),
        ("POST", base + "/family", {}, {"family": "mozi-007ba229e43c", "member_limit": 5, "member_offset": 10}),
        ("POST", base + "/specimen", {}, {"sha256": "a" * 64}),
        ("POST", base + "/search", {}, {"query": "pool.supportxmr.com", "limit": 7}),
        ("GET", base + "/recent", {"limit": "3", "offset": "0", "kind": "program"}, None),
        ("GET", base + "/recent", {"limit": "20", "offset": "0"}, None),
    ]
    assert len(captured) == len(expected)
    for request, (method, path, params, body) in zip(captured, expected, strict=True):
        assert request.method == method
        assert request.url.path == path
        assert dict(request.url.params) == params
        assert request.headers["Authorization"] == "Bearer customer-key"
        if body is not None:
            assert json.loads(request.content) == body
            assert "mozi" not in str(request.url) and "supportxmr" not in str(request.url)


@pytest.mark.asyncio
async def test_catalogue_tools_clamp_page_sizes_to_service_caps():
    """Removing the caps would ask the service for pages it refuses."""

    def handler(request):
        return json_response({"items": []})

    with mock_api(handler) as captured:
        await server.list_catalogue_families(limit=999)
        await server.get_catalogue_family("kit-76905372c23f", member_limit=999)
        await server.search_catalogue("example.test", limit=999)
        await server.recent_catalogue_specimens(limit=999)

    assert captured[0].url.params["limit"] == "100"
    assert json.loads(captured[1].content)["member_limit"] == 200
    assert json.loads(captured[2].content)["limit"] == 50
    assert captured[3].url.params["limit"] == "100"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool", "args", "secret"),
    [
        ("get_catalogue_family", ("<script>alert(1)</script>",), "<script>"),
        ("get_catalogue_family", (" mozi",), "mozi"),
        ("get_catalogue_family", ("x" * 80,), "x" * 80),
        ("get_catalogue_specimen", ("A" * 64,), "A" * 64),
        ("get_catalogue_specimen", ("a" * 63,), "a" * 63),
        ("search_catalogue", ("abc",), "abc"),
        ("search_catalogue", (" padded-query",), "padded-query"),
        ("search_catalogue", ("evil\x1b[2Jhost",), "evil"),
        ("search_catalogue", ("y" * 121,), "y" * 121),
        ("search_catalogue", ("example.test", True), "example.test"),
        ("list_catalogue_families", (0,), "0"),
        ("list_catalogue_families", (10, -1), "-1"),
        ("list_catalogue_families", (10, 10_001), "10001"),
        ("recent_catalogue_specimens", (10, 0, "secret-kind"), "secret-kind"),
        ("recent_catalogue_specimens", ("10",), "10"),
    ],
)
async def test_catalogue_invalid_input_does_not_call_http(tool, args, secret):
    """Removing local validation would send markup, control characters or unbounded pages to the API."""

    def handler(request):
        pytest.fail(f"unexpected HTTP request: {request.url}")

    with mock_api(handler) as captured:
        out = await getattr(server, tool)(*args)

    assert captured == []
    assert out == "Invalid request parameters."
    assert secret not in out


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 404, 429, 503])
async def test_catalogue_errors_are_explicit_without_echoing_the_server_detail(status):
    """The catalogue tools must report the status but never relay a server message verbatim."""

    def handler(request):
        return json_response({"detail": "SERVER_DETAIL_SENTINEL"}, status=status)

    with mock_api(handler):
        out = await server.search_catalogue("example.test")

    assert str(status) in out
    assert "SERVER_DETAIL_SENTINEL" not in out


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "detail, expected",
    [
        ("Feature requires a higher plan", "get_catalogue_specimen needs Threat Intel Pro (US$299 a month, 14-day free trial)"),
        ("Subscription inactive", "subscription on this key's account is not active"),
        ("Insufficient scope: requires 'read'", "does not have the scope this tool needs"),
        ("API key has expired", "this API key has expired"),
        ("Tenant account is inactive", "this BlackDome account is inactive"),
        ("SERVER_DETAIL_SENTINEL", "get_catalogue_specimen needs Threat Intel Pro (US$299 a month, 14-day free trial)"),
        (["not", "a", "string"], "get_catalogue_specimen needs Threat Intel Pro (US$299 a month, 14-day free trial)"),
    ],
)
async def test_catalogue_403_says_why_without_relaying_the_server_text(detail, expected):
    """A paying customer whose key expired or whose subscription lapsed must not be told to upgrade."""

    def handler(request):
        return json_response({"detail": detail}, status=403)

    with mock_api(handler):
        out = await server.get_catalogue_specimen("a" * 64)

    assert out.startswith("Access denied (403): ")
    assert expected in out
    assert "SERVER_DETAIL_SENTINEL" not in out


@pytest.mark.asyncio
async def test_catalogue_403_with_a_non_json_body_gets_the_generic_hint():
    def handler(request):
        return httpx.Response(403, text="<html>denied SERVER_DETAIL_SENTINEL</html>")

    with mock_api(handler):
        out = await server.recent_catalogue_specimens()

    assert out.startswith("Access denied (403): ")
    assert "recent_catalogue_specimens needs Threat Intel Pro (US$299 a month, 14-day free trial)" in out
    assert "SERVER_DETAIL_SENTINEL" not in out and "<html>" not in out


@pytest.mark.asyncio
async def test_catalogue_400_reads_as_an_invalid_request_not_an_outage():
    def handler(request):
        return json_response({"detail": "SERVER_DETAIL_SENTINEL"}, status=400)

    with mock_api(handler):
        out = await server.search_catalogue("example.test")

    assert out == "Invalid request (400): the service rejected these parameters."


def test_catalogue_tool_descriptions_say_sample_files_are_never_returned():
    """AI clients only see tool descriptions; each catalogue tool must say no sample file comes back."""
    for name in ("list_catalogue_families", "get_catalogue_family", "get_catalogue_specimen",
                 "search_catalogue", "recent_catalogue_specimens"):
        doc = " ".join((getattr(server, name).__doc__ or "").split())
        assert "never returned" in doc, name
        assert "genome_clusters" in doc, name


@pytest.mark.asyncio
async def test_lookup_reports_how_old_the_sighting_is():
    """A client weighs recency without date arithmetic; an unreadable date adds nothing."""
    from datetime import datetime, timezone

    now = datetime(2026, 12, 2, 4, 0, tzinfo=timezone.utc)
    fresh = server._with_recency({"ip": "192.0.2.7", "last_seen": "2026-12-01T12:10:34Z"}, now=now)
    assert fresh["recency"]["last_seen_age_hours"] == 15
    assert fresh["recency"]["last_seen_age_days"] == 0
    assert fresh["recency"]["active_in_last_24h"] is True
    old = server._with_recency({"ip": "192.0.2.7", "last_seen": "2026-11-09T21:50:10Z"}, now=now)
    assert old["recency"]["last_seen_age_days"] == 22
    assert old["recency"]["active_in_last_24h"] is False
    assert "hint" in old["recency"]["note"]
    # a clock a little behind the API never yields a negative age
    assert server._with_recency({"last_seen": "2026-12-03T00:00:00Z"}, now=now)["recency"]["last_seen_age_hours"] == 0
    for unreadable in ({"last_seen": "garbage"}, {"last_seen": None}, {"found": False}, ["x"]):
        assert server._with_recency(unreadable, now=now) == unreadable

    def handler(request):
        return httpx.Response(200, json={"ip": "192.0.2.7", "last_seen": "2026-11-09T21:50:10Z", "credentials_attempted": []})

    with mock_api(handler):
        parsed = json.loads(await server.lookup_attacker_ip("192.0.2.7"))
    assert parsed["recency"]["active_in_last_24h"] is False
    assert "older than a day" in server.lookup_attacker_ip.__doc__


@pytest.mark.asyncio
async def test_lookup_preserves_network():
    network = {"asn": 123, "owner": "Example ISP", "type": "isp"}

    def handler(request):
        return json_response({"ip": "1.2.3.4", "total_events": 1, "network": network})

    with mock_api(handler):
        result = json.loads(await server.lookup_attacker_ip("1.2.3.4"))

    assert result["network"] == network
