from copy import deepcopy
from pathlib import Path
import pytest
import yaml
from app.services.enrichment_service import enrich_finding, TARGETED_RULES, TARGETED_GUIDANCE


@pytest.mark.parametrize('rule', list(TARGETED_RULES))
@pytest.mark.parametrize('prefix', ['', 'backend.'])
def test_targeted_guidance_preserves_evidence(rule, prefix):
    original = {'rule_id': prefix + rule, 'category': 'SAST', 'scanner': 'Semgrep',
                'message': 'Original scanner evidence.', 'severity': 'HIGH', 'file': 'route.js',
                'line': 12, 'source_rule_ids': ['one', 'two'], 'evidence_count': 2}
    before = deepcopy(original)
    result = enrich_finding(original)
    assert original == before
    for key, value in original.items():
        assert result[key] == value
    assert result['description'] == original['message']
    assert result['guidance_source'] == 'TALGED Rule Guidance'
    assert 'This scan has not tested a deployed attack.' in result['recommendation']
    assert 'Review the flagged code and fix the unsafe pattern.' != result['recommended_action']


@pytest.mark.parametrize('rule,category', [('unknown-sql-rule', 'SAST'),
    ('foreign.request-to-shell-exec', 'SAST'), ('overlapping-eval-warnings', 'DEPENDENCY')])
def test_unrelated_findings_do_not_receive_targeted_fixes(rule, category):
    result = enrich_finding({'rule_id': rule, 'category': category, 'message': 'SQL eval shell'})
    assert result['recommendation'] not in {g['recommendation'] for g in TARGETED_GUIDANCE.values()}


def test_each_bundled_semgrep_rule_has_a_specific_next_step():
    ruleset = Path(__file__).resolve().parents[1] / "semgrep_rules" / "v1"
    missing = []
    rules_checked = 0
    for path in sorted(ruleset.rglob("*")):
        if path.suffix not in {".yml", ".yaml"}:
            continue
        for rule in (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("rules", []):
            rules_checked += 1
            qualified_id = ".".join((*path.parent.relative_to(ruleset.parent.parent).parts, rule["id"]))
            metadata = rule.get("metadata") or {}
            finding = enrich_finding({
                "rule_id": qualified_id,
                "scanner": "Semgrep",
                "category": "SAST",
                "rule_cwe": metadata.get("cwe"),
                "rule_remediation": metadata.get("talged_remediation"),
            })
            action = finding["recommended_action"]
            if not action.strip() or action.startswith("Open the flagged line"):
                missing.append(qualified_id)
    assert rules_checked
    assert not missing, missing


def test_sast_uses_rule_override_when_weakness_label_is_broader():
    finding = enrich_finding({
        "rule_id": "semgrep_rules.v1.javascript.angular.security.detect-angular-open-redirect",
        "scanner": "Semgrep",
        "category": "SAST",
        "rule_cwe": ["CWE-79: Cross-site scripting"],
    })
    assert "approved redirect destinations" in finding["recommended_action"]
    assert "rule_cwe" not in finding


def test_subprocess_audit_checks_argument_control():
    finding = enrich_finding({
        "rule_id": "semgrep_rules.v1.python.lang.security.audit.dangerous-subprocess-use-audit",
        "scanner": "Semgrep",
        "category": "SAST",
        "rule_cwe": ["CWE-78: OS command injection"],
    })
    assert finding["recommended_action"].startswith(
        "Check whether request or repository input can choose the executable, options, or arguments."
    )
    assert "If the executable is fixed and no shell is used" in finding["recommended_action"]
