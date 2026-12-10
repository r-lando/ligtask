from copy import deepcopy

from app.services.sast_guidance import semgrep_next_step

# Exact known rule IDs only; never infer a fix from an arbitrary title/message.
TARGETED_GUIDANCE = {
    "executable": {
        "recommendation": "Check who chooses the program or Node module being launched. Choose a fixed executable or module, or select from a small fixed allowed list. Pass user values separately as validated arguments and keep shell mode disabled. A separate argument list does not make a user-selected executable safe. Test that input cannot choose a different program or module. This scan has not tested a deployed attack.",
        "action": "Use a fixed executable or module and pass validated values as arguments.",
    },
    "pg-open": {
        "recommendation": "Check the flagged :value placeholder and the SQL quotes around it. Prefer a normal value placeholder and pass the value separately, letting pg-promise handle quoting. Do not use double quotes to surround SQL string values. Test inputs containing quotes and SQL-like text. This scan has not tested a deployed attack.",
        "action": "Replace the open :value placeholder with normal value formatting and separately supplied input.",
    },
    "pg-raw": {
        "recommendation": "Check the flagged pg-promise value and its matching placeholder. Replace :raw or ^ with a normal escaped value placeholder for user data, keeping the value separate from the SQL text. For table or column names, choose from a fixed allowed list and use the library's identifier formatting instead of raw user text. Test inputs containing quotes and unexpected SQL text. This scan has not tested a deployed attack.",
        "action": "Remove raw SQL formatting from the user-controlled value; use normal value formatting.",
    },
    "sql": {
        "recommendation": "Check where the query values come from. Keep the SQL statement separate from user input: use your database library's parameter placeholders and pass values separately, rather than joining them into the query text. For table names, column names, or sort options, choose from a fixed allowed list. Test normal inputs and inputs containing quotes; they should be treated as data, not SQL instructions. This scan has not tested a deployed attack.",
        "action": "Replace joined SQL values with parameter placeholders and separately supplied values.",
    },
    "shell": {
        "recommendation": "Check whether a user can control the command or its arguments. Prefer a library that performs the task without running a shell. If a process is needed, choose a fixed non-shell executable, pass arguments separately with shell mode disabled, and allow only the values and options your app needs. Passing an argument list to sh or bash with -c still runs shell commands. Test that unexpected options and command characters cannot change the intended task. This scan has not tested a deployed attack.",
        "action": "Stop putting user input into shell commands; use a fixed non-shell program with validated arguments.",
    },
    "eval": {
        "recommendation": "Check where the evaluated text comes from. Do not run user input as JavaScript. For numbers, convert the input to a number and reject non-finite or out-of-range values before using it. For JSON, use JSON.parse and validate the resulting structure. For calculations, use a restricted expression parser rather than eval or Function. Test that invalid input is rejected without being executed. This scan has not tested a deployed attack.",
        "action": "Replace dynamic JavaScript execution with parsing and validation for the data you expect.",
    },
}
TARGETED_RULES = {
    "semgrep_rules.v1.javascript.express.security.injection.execa-request-command-program": "executable",
    "semgrep_rules.v1.javascript.express.security.injection.execa-request-shell-command": "shell",
    "semgrep_rules.v1.javascript.express.security.injection.request-to-command-executable": "executable",
    "semgrep_rules.v1.javascript.express.security.injection.angular-route-sqlite-query": "sql",
    "semgrep_rules.v1.javascript.express.security.injection.koa-request-sequelize-query": "sql",
    "semgrep_rules.v1.javascript.express.security.injection.pg-promise-request-open-value": "pg-open",
    "semgrep_rules.v1.javascript.express.security.injection.pg-promise-request-raw-value": "pg-raw",
    "overlapping-sql-warnings": "sql",
    "semgrep_rules.v1.javascript.express.security.injection.tainted-sql-string": "sql",
    "semgrep_rules.v1.javascript.sequelize.security.audit.express-sequelize-injection": "sql",
    "semgrep_rules.v1.javascript.sequelize.security.audit.sequelize-raw-query": "sql",
    "overlapping-eval-warnings": "eval",
    "semgrep_rules.v1.javascript.browser.security.eval-detected": "eval",
    "semgrep_rules.v1.javascript.lang.security.audit.code-string-concat": "eval",
    **{f"semgrep_rules.v1.javascript.express.security.injection.{name}": "shell" for name in (
        "request-to-shell-exec", "request-to-shell-exec-helper", "request-to-explicit-shell-arguments",
        "request-to-promisified-shell-exec", "request-to-assigned-promisified-shell-exec", "request-to-windows-shell-tail")},
}


REMEDIATION_RULES = {
    "firebase-browser-config": {
        "description": "An API key was found in a Firebase browser configuration object. These keys identify the project and are normally public. This is not a confirmed private-secret leak; access restrictions were not checked.",
        "recommendation": "Verify that the key is limited to the intended Firebase services and that database and storage access rules protect user data. Never put service-account private keys or unrelated private API keys in browser code.",
        "reference_type": "TALGED Rule Guidance",
    },
    "browser-html-write": {
        "description": "JavaScript writes HTML at this location. Multiple rules flagged the same location; this is one review item, not multiple confirmed vulnerabilities. An attack depends on whether someone can control the inserted value and whether it is safely handled.",
        "recommendation": "Trace the inserted value. Use textContent when displaying plain text. If HTML is required, use a maintained HTML sanitizer and handle attribute values safely. Do not remove safe static markup simply to silence the warning.",
        "reference_type": "TALGED Rule Guidance",
    },
    # -------------------------------------------------
    # Correlated configuration findings
    # -------------------------------------------------

    "docker-container-root": {
        "description": (
            "The container may run with elevated "
            "privileges because an explicit non-root "
            "user is not configured."
        ),
        "recommendation": (
            "Configure the container to run as a "
            "dedicated non-root user using the "
            "Dockerfile USER instruction."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    # -------------------------------------------------
    # TALGED configuration findings
    # -------------------------------------------------

    "docker-root-user": {
        "description": (
            "The Dockerfile does not explicitly "
            "configure a non-root user for the "
            "container."
        ),
        "recommendation": (
            "Create or select a dedicated non-root "
            "user and use the Dockerfile USER "
            "instruction before the final runtime "
            "command."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    "docker-latest-tag": {
        "description": (
            "The Dockerfile uses the latest image "
            "tag, which does not identify a specific "
            "base-image version."
        ),
        "recommendation": (
            "Pin the base image to an appropriate "
            "specific version or immutable digest "
            "instead of using the latest tag."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    "docker-credential-arg-env": {
        "description": (
            "A variable name in a Dockerfile ARG or ENV instruction suggests a credential. "
            "Build arguments or environment variables can leave sensitive data in build metadata or images. "
            "The variable name alone cannot confirm a real credential."
        ),
        "recommendation": (
            "Use a Docker build secret mount for build-time credentials. Supply runtime credentials "
            "through the deployment environment’s secret management. If a real credential was exposed, rotate it. "
            "Rebuild the image and check that the credential is absent from its configuration and build metadata."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    "docker-add-instead-of-copy": {
        "description": (
            "The Dockerfile uses ADD even though its "
            "additional behavior may not be required."
        ),
        "recommendation": (
            "Use COPY for ordinary local file "
            "transfers when ADD-specific functionality "
            "is not required."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    # -------------------------------------------------
    # TALGED secret findings
    # -------------------------------------------------

    "generic-secret-assignment": {
        "description": (
            "A value assigned to a password or key-like name matched a detection rule. "
            "The value has not been tested and is not confirmed to be a private credential. "
            "Some browser configuration, such as Firebase client API keys, is intentionally public."
        ),
        "recommendation": (
            "Identify the service and purpose without sharing the value. If it is a private "
            "credential exposed in code, revoke or replace it and move it to protected storage. "
            "For Firebase browser configuration, verify API restrictions and database access "
            "rules; do not assume the key is private or that public configuration is automatically safe."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    "aws-access-key-id": {
        "description": (
            "A value matching the structure of an "
            "AWS access key identifier was detected."
        ),
        "recommendation": (
            "Remove the credential from the "
            "repository, revoke or rotate it if "
            "valid, and store credentials outside "
            "tracked source files."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    "github-token": {
        "description": (
            "A value matching the structure of a "
            "GitHub authentication token was "
            "detected."
        ),
        "recommendation": (
            "Remove the token from the repository, "
            "revoke or rotate it if valid, and use "
            "an appropriate secret-management "
            "mechanism."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    "private-key": {
        "description": (
            "Private-key material was detected in a "
            "repository file."
        ),
        "recommendation": (
            "Remove the private key from the "
            "repository, replace the affected key "
            "pair if necessary, and store private "
            "keys in an appropriate protected "
            "location."
        ),
        "reference_type": "TALGED Rule Guidance",
    },

    "database-connection-string": {
        "description": (
            "A database connection string that may "
            "contain sensitive connection information "
            "was detected."
        ),
        "recommendation": (
            "Remove sensitive database connection "
            "information from tracked files and load "
            "it through protected configuration or "
            "secret-management mechanisms."
        ),
        "reference_type": "TALGED Rule Guidance",
    },
}


def get_default_description(finding):
    """
    Create a safe fallback description using
    information already supplied by the scanner.
    """
    message = finding.get("message")

    if message:
        return message

    return (
        "A potential security issue was detected "
        "during repository assessment."
    )


def get_default_recommendation(finding):
    """
    Provide conservative fallback guidance for
    findings without a predefined TALGED rule.
    """
    category = finding.get(
        "category",
        ""
    ).upper()

    if category == "DEPENDENCY":
        package = finding.get("package") or "the affected package"
        version = finding.get("version")
        installed = f"{package} (installed version {version})" if version else package
        return (
            f"Check the advisory for a patched version of {installed}. If one is listed, "
            "update the dependency and its lockfile, run your tests, and scan again. "
            "If the advisory lists no patch, check for a workaround."
        )

    if category == "SAST":
        return (
            "Open the flagged line and read the scanner message to identify the behavior it detected. "
            "Use the guidance for your language or framework, then test that the feature still works and scan again."
        )

    if category == "SECRET":
        return (
            "Check with the credential owner whether this is a real secret. If it is, revoke or rotate it "
            "with the provider and move its replacement to protected storage. Scan again to check that "
            "the value is gone from the submitted files."
        )

    if category == "CONFIGURATION":
        return (
            "Open the reported configuration file and check whether the setting is used in your deployment. "
            "Follow the scanner guidance, then verify the effective setting after deployment."
        )

    return "Review the scanner message and the reported location before deciding what to change."


def determine_guidance_source(
    finding,
    predefined_rule,
):
    """
    Identify where the remediation guidance came
    from without inventing an external reference.
    """
    if predefined_rule:
        return predefined_rule.get(
            "reference_type",
            "TALGED Rule Guidance",
        )

    scanner = finding.get(
        "scanner",
        "Scanner",
    )

    if scanner == "OSV":
        return "OSV Advisory"

    if scanner == "Semgrep":
        return "Semgrep Finding"

    if scanner == "Multiple":
        return "Correlated Scanner Evidence"

    return "Scanner Finding"


RULE_ACTIONS = {
    "browser-html-write": "Check what supplies the inserted value. If the page should display plain text, use textContent.",
    "docker-container-root": "Set a dedicated non-root user in the Dockerfile and verify that the container still runs.",
    "docker-root-user": "Set a dedicated non-root user in the Dockerfile and verify that the container still runs.",
    "docker-latest-tag": "Replace the latest tag with an explicit supported image version, then rebuild and test the image.",
    "docker-add-instead-of-copy": "Use COPY for local files unless the build relies on ADD to download or unpack them.",
    "aws-access-key-id": "Ask the AWS account owner whether the flagged key ID belongs to an active credential. If its secret key was exposed, replace the credential.",
    "private-key": "Confirm with the key owner whether this is a private key in use. If it was exposed, replace it and remove it from the repository.",
    "database-connection-string": "Check whether the connection string contains real credentials. If so, rotate them and load the replacement through protected configuration.",
    "firebase-browser-config": "Check which Firebase services the key can access, and verify that database and storage rules protect user data.",
    "docker-credential-arg-env": (
        "Check whether the flagged Dockerfile variable holds a real credential. "
        "If it does, move it to Docker build secrets or your deployment’s secret manager, "
        "depending on when it’s used."
    ),
}


def get_default_recommended_action(finding):
    """
    Provide a short, plain-language action a
    developer can take right away, kept separate
    from the longer recommendation prose.
    """
    specific_action = RULE_ACTIONS.get(finding.get("rule_id"))
    if specific_action:
        return specific_action

    category = finding.get(
        "category",
        "",
    ).upper()

    if category == "DEPENDENCY":
        package = finding.get("package") or "the affected package"
        return (
            f"Check the advisory for a fixed version of {package}. "
            "If one is available, update the package and its lockfile. If there is no fix, check for a workaround."
        )

    if category == "SAST":
        if finding.get("scanner") == "Semgrep":
            action = semgrep_next_step(finding.get("rule_id"), finding.get("rule_cwe"))
            if action:
                return action
        return (
            "Open the flagged line and use the scanner message to see what triggered the finding. "
            "If the issue applies, follow the fix guidance and test the change."
        )

    if category == "SECRET":
        return (
            "Ask the credential owner whether the flagged value is real. "
            "If it is, revoke or replace it with the provider and remove it from the repository."
        )

    if category == "CONFIGURATION":
        return (
            "Check the setting used in your deployment."
        )

    return (
        "Review the scanner message and the reported location."
    )


def is_php_echo_rule(rule_id):
    rule_id = str(rule_id or "")
    qualified = "php.lang.security.injection.echoed-request"
    return rule_id in {"echoed-request", qualified} or rule_id.endswith("." + qualified)

def enrich_finding(finding):
    """
    Add standardized explanatory and remediation
    fields to one normalized/consolidated finding.
    """
    enriched = deepcopy(finding)

    rule_id = finding.get("rule_id")

    predefined_rule = (
        REMEDIATION_RULES.get(
            rule_id
        )
    )

    if not predefined_rule and finding.get("category") == "SAST":
        rule = str(rule_id or "")
        if rule.endswith(("insecure-innerhtml", "insecure-document-method", "html-in-template-string", "react-unsanitized-method")):
            predefined_rule = dict(REMEDIATION_RULES["browser-html-write"])
            predefined_rule["description"] = "A rule flagged HTML construction or insertion at this location. Review the inserted values and where the HTML is used. This alone does not prove that someone can run unwanted scripts in your app."

    if predefined_rule:
        description = (
            predefined_rule[
                "description"
            ]
        )

        recommendation = (
            predefined_rule[
                "recommendation"
            ]
        )
    else:
        description = (
            get_default_description(
                finding
            )
        )

        recommendation = (
            get_default_recommendation(
                finding
            )
        )

    if rule_id == "docker-credential-arg-env" and finding.get("message"):
        description = f"{finding['message']} {description}"

    enriched["description"] = (
        description
    )

    enriched["recommendation"] = (
        recommendation
    )

    enriched["recommended_action"] = (
        get_default_recommended_action(
            finding
        )
    )

    enriched["guidance_source"] = (
        determine_guidance_source(
            finding,
            predefined_rule,
        )
    )

    canonical_rule = str(rule_id or "").removeprefix("backend.")
    rule_remediation = enriched.pop("rule_remediation", None)
    enriched.pop("rule_cwe", None)
    if (finding.get("scanner") == "Semgrep"
            and canonical_rule.rsplit(".", 1)[-1].startswith("talged-")
            and isinstance(rule_remediation, str) and rule_remediation):
        enriched["recommendation"] = rule_remediation
        enriched["recommended_action"] = rule_remediation
        enriched["guidance_source"] = "TALGED SAST Rule"
    if finding.get("scanner") == "Semgrep" and canonical_rule.endswith("talged-django-session-cookie-httponly-disabled"):
        enriched["title"] = "Django Session Cookie HttpOnly Disabled"
        enriched["description"] = "This settings file explicitly disables HttpOnly, which allows client-side scripts to read the session cookie if these settings are active."
        enriched["recommendation"] = "Set SESSION_COOKIE_HTTPONLY = True in the active Django settings and verify the HttpOnly flag on the deployed session cookie."
        enriched["recommended_action"] = "Restore HttpOnly for Django session cookies."
        enriched["guidance_source"] = "TALGED SAST Rule"
    if finding.get("scanner") == "Semgrep" and canonical_rule.endswith("talged-php-session-cookie-httponly-disabled"):
        enriched["title"] = "PHP Session Cookie HttpOnly Disabled"
        enriched["description"] = "PHP code explicitly disables HttpOnly for session cookies. If this setting takes effect, client-side scripts can read the session cookie."
        enriched["recommendation"] = "Set session.cookie_httponly to 1 before starting the session and verify the HttpOnly flag on the deployed session cookie."
        enriched["recommended_action"] = "Enable HttpOnly for PHP session cookies."
        enriched["guidance_source"] = "TALGED SAST Rule"
    family = TARGETED_RULES.get(canonical_rule)
    if finding.get("category") == "SAST" and family:
        guidance = TARGETED_GUIDANCE[family]
        enriched["recommendation"] = guidance["recommendation"]
        enriched["recommended_action"] = guidance["action"]
        enriched["guidance_source"] = "TALGED Rule Guidance"
        # Keep scanner description/message, locations, severity and evidence intact.
    if finding.get("scanner") == "Semgrep" and is_php_echo_rule(rule_id):
        enriched["recommendation"] = (
            "Check where the page displays the user input. For ordinary text inside an HTML element, "
            "encode the user input so the browser displays it as text. For a URL, "
            "check the destination and allowed schemes before encoding the HTML attribute. "
            "Verify that input containing angle brackets displays as text and the page layout still works."
        )
        enriched["recommended_action"] = (
            "Check where the page displays the input. If it appears as ordinary text, "
            "HTML-encode it before displaying it."
        )
    return enriched


def enrich_findings(findings):
    """
    Enrich a collection of findings without
    modifying the original finding objects.
    """
    enriched_findings = []

    for finding in findings:
        enriched_findings.append(
            enrich_finding(
                finding
            )
        )

    return enriched_findings
