from zipfile import ZipFile
from io import BytesIO

import httpx
import pytest

from app.services import github_service as github
from app.services import database_service, job_service


@pytest.mark.parametrize("archive_host", ["codeload.github.com", "example.invalid"])
def test_pat_stays_on_github_api(monkeypatch, archive_host):
    sha = "a" * 40
    token = "github_pat_test"
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("README.md", "Test archive")
    paths = []

    def handle(request):
        paths.append(request.url.host)
        if request.url.host == "codeload.github.com":
            assert "authorization" not in request.headers
            return httpx.Response(200, content=buffer.getvalue(), headers={"content-type": "application/zip"})
        assert request.url.host == "api.github.com"
        assert request.headers["authorization"] == f"Bearer {token}"
        if "/zipball/" in request.url.path:
            assert request.url.path.endswith(sha)
            return httpx.Response(302, headers={"location": f"https://{archive_host}/archive"})
        if "/commits/" in request.url.path:
            return httpx.Response(200, json={"sha": sha})
        return httpx.Response(200, json={"default_branch": "main", "private": True})

    client = httpx.Client
    monkeypatch.setattr(github.httpx, "Client", lambda **kwargs: client(transport=httpx.MockTransport(handle), **kwargs))
    if archive_host == "codeload.github.com":
        result = github.retrieve_pat_repository("https://github.com/owner/repo", token)
        assert result["source_revision"]["commit_sha"] == sha
        assert result["archive_bytes"] == buffer.getvalue()
        assert token not in repr(result)
        assert paths[-1] == "codeload.github.com"
    else:
        with pytest.raises(github.GitHubRepositoryError, match="approved archive URL"):
            github.retrieve_pat_repository("https://github.com/owner/repo", token)
        assert paths == ["api.github.com"] * 3


def test_queue_handoff_does_not_store_pat(monkeypatch, tmp_path):
    monkeypatch.setattr(database_service, "DATABASE_PATH", tmp_path / "test.db")
    monkeypatch.setattr(job_service, "archive_path", lambda job_id: tmp_path / f"{job_id}.zip")
    job_service.initialize_jobs()
    token = "github_pat_test"
    url = "https://github.com/owner/repo"
    repository = {"full_name": "owner/repo", "source_revision": {"repository_url": url}}

    def download(repository_url, credential):
        assert (repository_url, credential) == (url, token)
        return {**repository, "archive_bytes": b"test archive"}

    def scan(repository_url, *, staged_repository):
        assert repository_url == url
        assert staged_repository == {**repository, "archive_bytes": b"test archive"}
        return {"assessment_id": "test-assessment"}

    monkeypatch.setattr(job_service, "retrieve_pat_repository", download)
    monkeypatch.setattr(job_service, "process_github_repository", scan)
    queued = job_service.submit_github(url, token=token)
    assert queued["status"] == "queued"
    claimed = job_service.claim_job("test-worker")
    assert token not in repr(claimed)
    assert job_service.execute_job(claimed) == ("test-assessment", None)
    assert not job_service.archive_path(claimed["id"]).exists()
