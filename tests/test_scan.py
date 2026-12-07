import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from k8sscan.cli import main
from k8sscan.engine import scan_paths
from k8sscan.model import Severity
from k8sscan.rules.images import image_problem

FIXTURES = Path(__file__).parent / "fixtures"
JSON_KEYS = {
    "rule_id",
    "severity",
    "path",
    "line",
    "kind",
    "namespace",
    "name",
    "container",
    "message",
    "fix",
}


def scan(name: str):
    result = scan_paths([str(FIXTURES / name)], Severity.low)
    assert result.errors == [], result.errors
    return result.findings


def rule_ids(name: str) -> set[str]:
    return {finding.rule_id for finding in scan(name)}


def test_clean_manifest_has_no_findings():
    assert scan("clean.yaml") == []


def test_missing_resources_names_the_gap():
    findings = scan("missing_resources.yaml")
    assert [(item.rule_id, item.container) for item in findings] == [
        ("missing-resources", "api")
    ]
    assert "requests.cpu" in findings[0].message
    assert "limits" not in findings[0].message
    assert findings[0].severity == Severity.medium


def test_missing_probes_are_separate_findings():
    findings = scan("missing_probes.yaml")
    messages = {item.message for item in findings}
    assert messages == {
        "Container has no readinessProbe.",
        "Container has no livenessProbe.",
    }
    assert {item.rule_id for item in findings} == {"missing-probes"}


def test_latest_tag_covers_tags_digests_and_extra_containers():
    flagged = {item.container for item in scan("latest_tag.yaml")}
    assert flagged == {
        "untagged",
        "latest",
        "empty",
        "registry-port",
        "digest-latest",
        "migrate",
        "debug",
    }


def test_image_problem_accepts_pinned_references():
    assert image_problem("example.com/app:1.2.3") is None
    assert image_problem("nginx@sha256:abc") is None
    assert image_problem("registry.example.com:5000/api:1.2.3") is None
    assert image_problem("nginx") == "untagged"
    assert image_problem("nginx:latest") == "latest"
    assert image_problem("nginx:") == "empty"
    assert image_problem("") == "missing"
    assert image_problem(None) == "missing"


def test_run_as_root_skips_a_non_root_container():
    findings = scan("run_as_root.yaml")
    assert {item.container for item in findings} == {
        "implicit",
        "numeric-root",
        "explicit-root",
    }
    by_name = {item.container: item.message for item in findings}
    assert "runAsUser to 0" in by_name["numeric-root"]
    assert "runAsNonRoot to false" in by_name["explicit-root"]
    assert "may run as root" in by_name["implicit"]


def test_privileged_container_distinguishes_escalation():
    findings = scan("privileged.yaml")
    pairs = {(item.container, item.message) for item in findings}
    assert ("full", "Container sets privileged: true, which grants full access to the host.") in pairs
    assert any(container == "escalates" and "allowPrivilegeEscalation: true" in message for container, message in pairs)
    assert any(container == "unset" and "does not set allowPrivilegeEscalation" in message for container, message in pairs)
    assert all(container != "locked" for container, _message in pairs)
    assert {item.rule_id for item in findings} == {"privileged-container"}


def test_hardcoded_secrets_ignore_references_and_lookalikes():
    findings = scan("secrets.yaml")
    assert {item.rule_id for item in findings} == {"hardcoded-secret"}
    manifests = {item.name for item in findings if item.container is None}
    assert manifests == {"from-string", "from-data"}
    env_hits = [item for item in findings if item.container == "api"]
    assert len(env_hits) == 1
    assert "API_TOKEN" in env_hits[0].message
    assert all(item.severity == Severity.critical for item in findings)


def test_host_namespace_lists_enabled_fields():
    findings = scan("host_namespace.yaml")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "host-namespace"
    assert finding.container is None
    assert "hostNetwork" in finding.message
    assert "hostPID" in finding.message
    assert "hostIPC" not in finding.message


def test_missing_network_policy_is_one_finding_per_namespace():
    findings = scan("network.yaml")
    assert {item.rule_id for item in findings} == {"missing-network-policy"}
    assert {item.namespace for item in findings} == {"alpha", "default"}
    alpha = next(item for item in findings if item.namespace == "alpha")
    assert alpha.name == "alpha-a"
    assert all(item.container is None for item in findings)


def test_multi_doc_skips_non_resources_and_keeps_line_numbers():
    findings = scan("multi.yaml")
    assert [(item.rule_id, item.name) for item in findings] == [("latest-tag", "bad")]
    assert findings[0].line is not None and findings[0].line > 1


def test_cronjob_pod_spec_is_scanned():
    findings = scan("cronjob.yaml")
    assert [(item.kind, item.rule_id, item.container, item.message) for item in findings] == [
        ("CronJob", "missing-probes", "sweep", "Container has no livenessProbe.")
    ]


def test_pod_security_context_is_inherited_until_overridden():
    findings = scan("inheritance.yaml")
    assert [(item.rule_id, item.container) for item in findings] == [
        ("run-as-root", "rooty")
    ]
    assert "runAsUser to 0" in findings[0].message


def test_min_severity_filters_medium_findings():
    path = str(FIXTURES / "missing_resources.yaml")
    kept = scan_paths([path], Severity.high)
    assert kept.findings == []
    medium = scan_paths([path], Severity.medium)
    assert len(medium.findings) == 1


def test_json_format_and_exit_code(capsys):
    code = main(["scan", str(FIXTURES / "latest_tag.yaml"), "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert isinstance(payload, list)
    assert payload
    assert set(payload[0]) == JSON_KEYS
    assert {item["container"] for item in payload if item["rule_id"] == "latest-tag"} >= {"latest"}
    assert all(item["severity"] == "high" for item in payload)


def test_text_report_includes_fix(capsys):
    code = main(["scan", str(FIXTURES / "host_namespace.yaml")])
    captured = capsys.readouterr()
    assert code == 1
    assert "[HIGH] host-namespace" in captured.out
    assert "file:" in captured.out
    assert "resource: Pod/demo/host" in captured.out
    assert "message:" in captured.out
    assert "fix:" in captured.out
    assert "container:" not in captured.out


def test_clean_exit_code(capsys):
    code = main(["scan", str(FIXTURES / "clean.yaml"), "--format", "json"])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out) == []


def test_parse_error_does_not_abort_sibling_files(capsys):
    code = main(["scan", str(FIXTURES / "broken")])
    captured = capsys.readouterr()
    assert code == 2
    assert "bad.yaml" in captured.err
    assert "notes.txt" not in captured.err
    assert "[HIGH] latest-tag" in captured.out
    assert "good.yaml" in captured.out


def test_missing_path_is_an_error(capsys):
    code = main(["scan", str(FIXTURES / "missing.yaml")])
    captured = capsys.readouterr()
    assert code == 2
    assert "path does not exist" in captured.err


def test_usage_error_exits_2():
    assert main(["scan"]) == 2


def test_non_workload_resource_is_ignored(tmp_path):
    manifest = tmp_path / "svc.yaml"
    manifest.write_text(
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: api\nspec:\n  ports:\n    - port: 80\n",
        encoding="utf-8",
    )
    result = scan_paths([str(manifest)], Severity.low)
    assert result.findings == []
    assert result.errors == []


def test_directory_scan_finds_nested_yaml(tmp_path):
    nested = tmp_path / "apps"
    nested.mkdir()
    nested.joinpath("cron.yml").write_text(
        (FIXTURES / "cronjob.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    result = scan_paths([str(tmp_path)], Severity.low)
    assert result.errors == []
    assert [item.kind for item in result.findings] == ["CronJob"]
