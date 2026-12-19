"""Audit 14 repro (independent red-team pass on main cb5b262): node agent and self-updater.

N8  Request bodies are validated before the bearer token is checked, so an unauthenticated caller gets
    a 422 that names the API's fields and echoes the request back (the schema endpoints are disabled
    for exactly this reason, Audit 4 N4), and large bodies are parsed before authentication.
N9  Any non-empty bearer token is accepted (a 1-character token starts and serves). The agent is
    reachable over the LAN or tailnet, and there is no rate limit.
U10 A repo URL with credentials (https://user:token@host/...) is copied into the update result when
    git fails, and from there into the action log and operator output.
U11 Plain http:// and git:// repo URLs are accepted. The fetched code is executed on the host, and
    the only post-fetch check is py_compile, so a network attacker can substitute the release.
"""
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from clawops.config import SelfUpdateConfig
from clawops.node_agent import NodeAgentPolicy, PackageInstallerRunner, create_node_agent_app
from clawops.store import StateStore
from clawops.updater import AtomicSelfUpdater, _validate_repo_url

SECRET = "ZqXv7rT2mN9kLw4pBc8s"
TOKEN = "k" * 40


def _client():
    runner = PackageInstallerRunner(pkg_manager="apt-get", run_fn=lambda cmd: (0, ""))
    app = create_node_agent_app(NodeAgentPolicy(bearer_token=TOKEN), package_runner=runner)
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize("path,kwargs", [
    ("/v1/maintenance/install", {"json": {"unexpected": SECRET}}),
    ("/v1/maintenance/upgrade", {"json": {}}),
    ("/v1/maintenance/restart", {"json": {"service": 123}}),
])
def test_n8_unauthenticated_invalid_body_gets_401_not_a_validation_report(path, kwargs):
    r = _client().post(path, **kwargs)
    assert r.status_code == 401, f"{path} answered {r.status_code} before authentication: {r.text[:120]}"
    assert SECRET not in r.text


def test_n8_unauthenticated_diagnose_without_params_gets_401():
    r = _client().get("/v1/diagnose")
    assert r.status_code == 401, f"answered {r.status_code} before authentication: {r.text[:120]}"


@pytest.mark.parametrize("token", ["x", "secret", "a" * 8, "a" * 15])
def test_n9_short_bearer_tokens_are_refused(token):
    with pytest.raises(ValueError):
        create_node_agent_app(NodeAgentPolicy(bearer_token=token))


def test_n9_a_long_random_token_still_works():
    r = _client().get("/v1/health", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200


def _updater(tmp_path, url):
    cfg = SelfUpdateConfig(repo_url=url, branch="main", install_root=tmp_path / "root", require_primary_wan=False)
    return AtomicSelfUpdater(cfg, StateStore(tmp_path / "s.db"))


def test_u10_git_failure_does_not_echo_repo_url_credentials(tmp_path):
    result = _updater(tmp_path, f"https://deploy:{SECRET}@127.0.0.1:9/x.git").apply_update()
    assert result.status == "failed"
    assert SECRET not in result.reason, f"credentials leaked into the update result: {result.reason[:200]}"


def test_u10_unsupported_scheme_error_does_not_echo_credentials(tmp_path):
    result = _updater(tmp_path, "https://example.test/x.git").apply_update(repo_url=f"ftp://deploy:{SECRET}@h/x")
    assert result.status == "failed"
    assert SECRET not in result.reason, f"credentials leaked into the update result: {result.reason[:200]}"


@pytest.mark.parametrize("url", ["http://example.test/o/r.git", "git://example.test/o/r.git", "HTTP://example.test/o/r.git"])
def test_u11_unauthenticated_unencrypted_repo_transports_are_refused(url):
    with pytest.raises(ValueError):
        _validate_repo_url(url)


@pytest.mark.parametrize("url", ["https://example.test/o/r.git", "ssh://git@example.test/o/r.git", "git@example.test:o/r.git"])
def test_u11_controls_https_and_ssh_remain_valid(url):
    assert _validate_repo_url(url) == url
