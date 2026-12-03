import json

from app.services.config_service import scan_configurations
from app.services.enrichment_service import enrich_findings
from app.services.finding_normalizer import normalize_config_findings
from app.services.pdf_report_service import build_finding_section, create_styles


def test_docker_credential_rule_reports_names_and_omits_values(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "\n".join([
            "FROM alpine:3.20",
            "USER 10001",
            "# ARG COMMENTED_TOKEN",
            "ARG DEPLOY_TOKEN",
            "ENV APP_PORT=8080 TOKEN_ENDPOINT=example.invalid",
            'ENV APP_MODE=demo DATABASE_PASSWORD="sample credential value" ' + "\\",
            "    PRIVATE_KEY=another-fixture-value",
            "env LEGACY_API_KEY another legacy value",
            "RUN <<EOF",
            "ARG EXAMPLE_TOKEN",
            "EOF",
        ]),
        encoding="utf-8",
    )

    scan = scan_configurations(tmp_path)
    findings = enrich_findings(normalize_config_findings(scan, tmp_path))
    assert [(finding["rule_id"], finding["file"], finding["line"]) for finding in findings] == [
        ("docker-credential-arg-env", "Dockerfile", line) for line in [4, 6, 6, 8]
    ]
    report_text = []
    for index, (finding, name) in enumerate(zip(
        findings, ["DEPLOY_TOKEN", "DATABASE_PASSWORD", "PRIVATE_KEY", "LEGACY_API_KEY"], strict=True,
    ), start=1):
        assert name in finding["message"]
        assert "secret mount" in finding["recommendation"]
        section = build_finding_section(finding, index, create_styles())
        texts = [item.getPlainText() for item in section if hasattr(item, "getPlainText")]
        assert any(name in text for text in texts)
        report_text.extend(texts)

    rendered = json.dumps(findings) + "\n".join(report_text)
    for value in ["sample credential value", "another-fixture-value", "another legacy value"]:
        assert value not in rendered
