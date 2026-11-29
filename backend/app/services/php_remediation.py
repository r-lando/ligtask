import re
from pathlib import Path

from app.services.secret_service import SECRET_RULES


def is_php_echo_rule(rule_id):
    rule_id = str(rule_id or "")
    qualified = "php.lang.security.injection.echoed-request"
    return rule_id in {"echoed-request", qualified} or rule_id.endswith("." + qualified)


HTML_TEXT_ECHO = re.compile(
    r'echo[ \t]+"<(?P<tag>h[1-6]|p|div|span)>(?P<before>[A-Za-z ,.!?]{0,48})'
    r'(?P<variable>\$[A-Za-z_][A-Za-z0-9_]{0,63})(?P<after>[ ,.!?]{0,24})'
    r'</(?P=tag)>";'
)


def php_echo_remediation(match, repository_path):
    if not is_php_echo_rule(match.get("check_id")):
        return None

    start, end = match.get("start", {}), match.get("end", {})
    offset, column = start.get("offset"), start.get("col")
    if (start.get("line") != end.get("line") or type(offset) is not int
            or type(column) is not int or not 1 <= column <= 128 or offset < column - 1):
        return None

    root = Path(repository_path).resolve()
    try:
        path = Path(match.get("path") or "").resolve()
        if not path.is_relative_to(root) or path.suffix.lower() != ".php":
            return None
        with path.open("rb") as source:
            source.seek(offset - column + 1)
            line = source.readline(512).decode("ascii")
    except (OSError, UnicodeError, ValueError):
        return None

    code = line.rstrip("\r\n").rstrip(" \t")
    if len(line) == 512 or code[:column - 1].strip():
        return None
    code = code[column - 1:]
    parts = HTML_TEXT_ECHO.fullmatch(code)
    if not parts or any(rule["pattern"].search(code) for rule in SECRET_RULES):
        return None

    tag, before, variable, after = parts.group("tag", "before", "variable", "after")
    return {
        "original": code,
        "replacement": (
            f"echo '<{tag}>{before}' . "
            f"htmlspecialchars({variable}, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')"
            f" . '{after}</{tag}>';"
        ),
    }
