# Custom Dockerfile credential rule

| Panel recommendation | Implementation | Verification evidence |
| --- | --- | --- |
| Study rule-based scanning and implement a custom rule | TALGED’s Configuration scanner uses `docker-credential-arg-env` to flag Dockerfile `ARG` and `ENV` declarations with credential-like variable names. The finding reports the instruction line and variable name. | The regression test checks bare build arguments, multiple environment assignments, continuation lines, and legacy environment declarations. It verifies that ordinary settings, a comment, and a shell heredoc example are ignored. It also checks the saved finding text and PDF section for value redaction. |

A match identifies possible unsafe handling of a credential. Whether the variable is actually supplied with a secret must be checked separately.

For a demo, upload a ZIP containing a Dockerfile with `FROM alpine:3.20`, `USER 10001`, `ARG DEPLOY_TOKEN`, `ENV APP_PORT=8080`, and `ENV DATABASE_PASSWORD=demo-only-value`. Expect two findings under Configuration. Inspect their file locations and recommended actions, then export the PDF and check that the variable names appear while the fixture value is omitted.

The rule follows [Docker’s guidance on build secrets](https://docs.docker.com/build/building/secrets/).

On December 3, 2026, the browser demo completed with two Medium Configuration findings at Dockerfile lines 4 and 6. Both finding details showed the variable name and remediation without the fixture value. The PDF downloaded successfully. A separate pipeline check verified that the generated PDF contained both names and omitted the fixture value.
