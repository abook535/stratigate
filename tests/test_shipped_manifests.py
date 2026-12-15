"""What ships in deploy/k8s must work as shipped (security review
2026-12-08, finding 28).

The example ConfigMap once carried a demo policy written for an older policy
language: applying the example gave a gateway that would not start.
"""

import json
from pathlib import Path

import yaml
from tmspl.gate import UNCHECKED, Gate
from tmspl.load import parse_policy_text

import upstreams

K8S = Path(__file__).parent.parent / "deploy" / "k8s"


def _config() -> dict:
    return yaml.safe_load((K8S / "configmap.yaml").read_text())["data"]


def test_the_shipped_policy_loads_with_nothing_to_report():
    policy, findings = parse_policy_text(_config()["policy.yaml"])
    assert findings == []
    Gate(policy, None, tools=UNCHECKED)          # and a gate can be built on it


def test_the_shipped_policy_lets_nothing_through_until_it_is_written():
    """A starting point that gates everything: no tool is open or logged, no
    pattern exists to run one in, and a model may not write its own plan."""
    policy, _ = parse_policy_text(_config()["policy.yaml"])
    assert policy.classification.default == "gated"
    assert not policy.classification.open and not policy.classification.logged
    assert policy.patterns == [] and not policy.adhoc_plans.enabled
    assert not policy.linkages and not policy.http_checks


def test_the_shipped_upstreams_are_a_valid_configuration():
    assert upstreams.check_names(json.loads(_config()["upstreams.json"])) == []


def test_every_shipped_manifest_is_yaml():
    for path in sorted(K8S.glob("*.yaml")):
        assert list(yaml.safe_load_all(path.read_text())), path.name


# ---- only a 2xx reply is an answer (the other half of finding 28) ------------

import httpx
import pytest

import outbound

PASS = {"verdict": "pass"}


@pytest.fixture
def answer():
    def set_reply(status: int, body=PASS, headers=None):
        outbound.set_transport(httpx.MockTransport(
            lambda request: httpx.Response(status, json=body, headers=headers)))
    yield set_reply
    outbound.set_transport(None)


@pytest.mark.parametrize("status", [200, 201, 299])
async def test_a_2xx_reply_is_the_answer(answer, status):
    answer(status)
    assert await outbound.request({"url": "https://c.test/v"}, {}) == PASS
    assert await outbound.post_json("https://c.test/v", {}, timeout=5,
                                    allowlist_check=lambda url: True) == PASS


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 300, 304, 199, 400, 500])
async def test_anything_else_is_a_failed_call_even_with_a_passing_body(answer, status):
    """A redirect is not followed, and its body is whatever stands in front
    of the receiver. It carried `{"verdict": "pass"}` here, and used to be
    judged as the checker's verdict."""
    answer(status, headers={"location": "https://elsewhere.test/login"})
    with pytest.raises(outbound.OutboundError, match=f"HTTP {status}"):
        await outbound.request({"url": "https://c.test/v"}, {})
    with pytest.raises(outbound.OutboundError, match=f"HTTP {status}"):
        await outbound.post_json("https://c.test/v", {}, timeout=5,
                                 allowlist_check=lambda url: True)

