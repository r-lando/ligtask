import json
import os
import shutil
import subprocess
import sysconfig
import re
from pathlib import Path

# Bound each rule/file check independently of the full scanner process.
SEMGREP_RULE_TIMEOUT_SECONDS = 20
SEMGREP_TIMEOUT_SECONDS = 180
SEMGREP_MAX_TARGET_BYTES = 5 * 1024 * 1024
EXPECTED_SKIP_REASONS = (
    "semgrepignore_patterns_match",
    "cli_include_flags_do_not_match",
    "cli_exclude_flags_match",
)

SEMGREP_RULES_PATH = (
    Path(__file__).resolve().parents[2]
    / "semgrep_rules"
    / "v1"
)


def semgrep_command():
    executable = "semgrep.exe" if os.name == "nt" else "semgrep"
    installed = Path(sysconfig.get_path("scripts")) / executable
    if installed.is_file():
        return str(installed)
    return shutil.which(executable) or "semgrep"


def semgrep_available():
    if not SEMGREP_RULES_PATH.is_dir():
        return False
    try:
        result = subprocess.run(
            [semgrep_command(), "--version"],
            capture_output=True,
            timeout=15,
            check=False,
            env={**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and bool(result.stdout.strip())


def has_django_evidence(repository_path):
    """Require a Python Django import, not a generic HTML form."""
    for path in Path(repository_path).rglob("*.py"):
        if any(part in {".venv", "venv", "node_modules", ".git"} for part in path.parts):
            continue
        try:
            if path.stat().st_size <= 2 * 1024 * 1024 and re.search(
                r"(?m)^\s*(?:from\s+django(?:\.|\s)|import\s+django\b)",
                path.read_text(encoding="utf-8"),
            ):
                return True
        except (OSError, UnicodeError):
            continue
    return False


def semgrep_failure(
    message,
    *,
    timed_out=False,
    exit_code=None,
):
    """
    Return a consistent Semgrep failure result.

    Scanner failures do not include repository
    contents or raw scanner stderr.
    """
    return {
        "success": False,
        "findings_count": 0,
        "findings": [],
        "error": message,
        "timed_out": timed_out,
        "exit_code": exit_code,
    }


def scan_coverage(output):
    """Summarize execution evidence without exposing paths or scanner messages."""
    paths = output.get("paths")
    known = isinstance(paths, dict) and isinstance(paths.get("scanned"), list)
    scanned = len(paths["scanned"]) if known else None
    skipped = paths.get("skipped", []) if isinstance(paths, dict) else []
    skipped_count = len(skipped) if isinstance(skipped, list) else 0
    excluded_count = sum(
        isinstance(target, dict) and target.get("reason") in EXPECTED_SKIP_REASONS
        for target in skipped
    ) if isinstance(skipped, list) else 0
    size_skip_count = sum(
        isinstance(target, dict) and target.get("reason") == "exceeded_size_limit"
        for target in skipped
    ) if isinstance(skipped, list) else 0
    other_skip_count = skipped_count - excluded_count - size_skip_count
    errors = output.get("errors", [])
    rules = output.get("skipped_rules", [])
    error_count = len(errors) if isinstance(errors, list) else 1
    rule_count = len(rules) if isinstance(rules, list) else 1
    incomplete = (not known or size_skip_count or other_skip_count or error_count or rule_count
                  or not isinstance(skipped, list))
    if known and scanned == 0:
        status = "not_run"
        note = "No source files were checked by the code scanner. Zero findings does not mean the code is safe."
    elif incomplete:
        status = "partial"
        note = "Semgrep ran, but source-code coverage was incomplete. Findings from the checks that ran are included."
    else:
        status = "completed"
        note = "The code scanner finished checking its selected files. This does not establish coverage of every language or security issue."
    details = []
    if scanned is not None:
        details.append(f"Files checked: {scanned}.")
    else:
        details.append("The scanner did not report which files were checked.")
    if excluded_count:
        details.append(f"Files excluded by scan settings: {excluded_count}.")
    if size_skip_count:
        files = "file was" if size_skip_count == 1 else "files were"
        details.append(f"{size_skip_count} {files} skipped for exceeding Semgrep's per-file size limit.")
    if other_skip_count:
        details.append(f"Files skipped for other reasons: {other_skip_count}.")
    if not isinstance(skipped, list):
        details.append("The scanner did not report which files were skipped.")
    if error_count:
        details.append(f"Scanner problems: {error_count}; some checks may not have finished.")
    if rule_count:
        details.append(f"Rules skipped: {rule_count}.")
    return status, note + " " + " ".join(details), {
        "files_scanned": scanned, "files_skipped": skipped_count,
        "errors_count": error_count, "rules_skipped": rule_count,
    }


def run_semgrep(repository_path: Path):
    """
    Run Semgrep against a repository using the
    frozen local TALGED production ruleset with
    controlled timeout and failure handling.
    """

    repository_path = Path(repository_path)

    if not SEMGREP_RULES_PATH.is_dir():
        return semgrep_failure(
            "Source code was not checked because Semgrep's rules were unavailable."
        )

    command = [
        semgrep_command(),
        "--config",
        str(SEMGREP_RULES_PATH),
        "--json",
        "--verbose",
        "--max-target-bytes",
        str(SEMGREP_MAX_TARGET_BYTES),
        "--timeout",
        str(SEMGREP_RULE_TIMEOUT_SECONDS),
        str(repository_path),
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SEMGREP_TIMEOUT_SECONDS,
            check=False,
        )

    except subprocess.TimeoutExpired:
        return semgrep_failure(
            (
                "Semgrep exceeded the "
                f"{SEMGREP_TIMEOUT_SECONDS}-second "
                "analysis timeout."
            ),
            timed_out=True,
        )

    except FileNotFoundError:
        return semgrep_failure(
            "Source code was not checked because Semgrep was unavailable.",
        )

    except OSError:
        return semgrep_failure(
            "Source code was not checked because TALGED could not start Semgrep.",
        )

    if result.returncode != 0:
        return semgrep_failure(
            (
                "Semgrep terminated with a "
                "scanner execution error."
            ),
            exit_code=result.returncode,
        )

    if not result.stdout.strip():
        return semgrep_failure(
            "Semgrep produced no analysis output.",
            exit_code=result.returncode,
        )

    try:
        semgrep_output = json.loads(result.stdout)

    except json.JSONDecodeError:
        return semgrep_failure(
            (
                "Unable to parse Semgrep "
                "analysis output."
            ),
            exit_code=result.returncode,
        )

    if not isinstance(semgrep_output, dict) or not isinstance(semgrep_output.get("results"), list):
        return semgrep_failure("Semgrep produced an invalid analysis result.", exit_code=result.returncode)

    scan_status, coverage_note, coverage = scan_coverage(semgrep_output)
    findings = []
    django_evidence = has_django_evidence(repository_path)
    excluded_framework_matches = 0

    for finding in semgrep_output.get(
        "results",
        [],
    ):
        if (str(finding.get("check_id", "")).endswith((
                "django-no-csrf-token", "talged-django-session-cookie-httponly-disabled",
            ))
                and not django_evidence):
            excluded_framework_matches += 1
            continue
        findings.append(
            {
                "rule_id": finding.get(
                    "check_id"
                ),
                "file": finding.get(
                    "path"
                ),
                "line": finding.get(
                    "start",
                    {},
                ).get(
                    "line"
                ),
                "match_start": [finding.get("start", {}).get("line"), finding.get("start", {}).get("col")],
                "match_end": [finding.get("end", {}).get("line"), finding.get("end", {}).get("col")],
                "rule_remediation": finding.get("extra", {}).get("metadata", {}).get("talged_remediation"),
                "rule_cwe": finding.get("extra", {}).get("metadata", {}).get("cwe"),
                "severity": finding.get(
                    "extra",
                    {},
                ).get(
                    "severity"
                ),
                "message": finding.get(
                    "extra",
                    {},
                ).get(
                    "message"
                ),
            }
        )

    return {
        "success": True,
        "scan_status": scan_status,
        "coverage": coverage,
        "note": coverage_note + (f" {excluded_framework_matches} Django form-rule matches excluded: no Python Django import found in submitted files." if excluded_framework_matches else ""),
        "findings_count": len(findings),
        "findings": findings,
        "error": None,
        "timed_out": False,
        "exit_code": result.returncode,
    }
