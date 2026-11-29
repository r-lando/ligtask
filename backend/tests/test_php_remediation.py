import pytest

from app.services.php_remediation import php_echo_remediation
from app.services.semgrep_service import run_semgrep


@pytest.mark.parametrize(("tag", "variable"), [("h1", "$name"), ("p", "$studentName")])
def test_php_replacement_preserves_markup_and_variable(tmp_path, tag, variable):
    code = f'echo "<{tag}>Welcome, {variable}</{tag}>";'
    fix = php_echo_remediation(make_match(tmp_path, code), tmp_path)
    assert fix == {
        "original": code,
        "replacement": (
            f"echo '<{tag}>Welcome, ' . "
            f"htmlspecialchars({variable}, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</{tag}>';"
        ),
    }


def test_php_url_attribute_gets_no_replacement(tmp_path):
    code = r'echo "<a href=\"$url\">Visit</a>";'
    assert php_echo_remediation(make_match(tmp_path, code), tmp_path) is None


def test_semgrep_finding_includes_reviewed_replacement(tmp_path):
    (tmp_path / "example.php").write_text(
        '<?php\n$name = $_GET["name"];\necho "<h1>Welcome, $name</h1>";\n',
        encoding="ascii",
    )
    scan = run_semgrep(tmp_path)
    assert scan["success"], scan["error"]
    finding = next(item for item in scan["findings"] if item["rule_id"].endswith("echoed-request"))
    assert finding["suggested_fix"]["original"] == 'echo "<h1>Welcome, $name</h1>";'
    assert "htmlspecialchars($name," in finding["suggested_fix"]["replacement"]


def make_match(root, code):
    prefix = b"<?php\r\n"
    path = root / "example.php"
    path.write_bytes(prefix + b"  " + code.encode("ascii") + b"\r\n")
    return {
        "check_id": "php.lang.security.injection.echoed-request",
        "path": str(path),
        "start": {"line": 2, "col": 3, "offset": len(prefix) + 2},
        "end": {"line": 2, "col": 3 + len(code)},
    }
