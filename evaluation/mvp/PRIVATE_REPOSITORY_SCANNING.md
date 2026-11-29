# Private repository scanning

The fine-grained personal access token flow is implemented for manual scans. The GitHub App flow remains a proposal for a broader rollout.

## Fine-grained personal access token

1. The user creates a short-lived fine-grained token on GitHub for one selected repository with **Contents: Read-only**. Organization approval may be required.
2. The signed-in TALGED user enters the repository URL, pastes the token into a masked field, and starts the scan.
3. FastAPI verifies repository access with the token, resolves the commit, and downloads its archive before queuing the scan. TALGED discards the token after the download and keeps it out of URLs, logs, browser storage, and job records.
4. Each new scan requires the user to supply a valid token again. The GitHub token remains valid until it expires or the user revokes it.

## GitHub App

1. Register the app under the personal `r-lando` account. For the first test, restrict installation to that account. Request read-only Contents and Metadata access to selected repositories.
2. The user clicks **Connect GitHub**, links their GitHub account, and approves access on GitHub. A repository or organization owner approves installation where required.
3. The user selects an approved repository and starts a scan. TALGED checks both the linked GitHub user's repository access and the app installation's access before downloading, including when a queued job starts.
4. FastAPI fetches the selected commit with a short-lived installation token scoped to that repository. Users authorize on GitHub without pasting a token into TALGED.

Both flows reuse TALGED's analysis pipeline. Analyze source without executing it, remove temporary files after success or failure, and restrict reports to the requesting account. Explain source handling, report retention, and external checks before submission. Test denied, expired, and revoked access and verify that another TALGED account cannot access the report.
