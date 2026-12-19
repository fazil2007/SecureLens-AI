import stat
import zipfile

import pytest

from app.archive_safety import UnsafeArchiveError, extract_source_archive


def _zip(path, entries):
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)


def test_extracts_regular_source_files(tmp_path):
    archive = tmp_path / "project.zip"
    target = tmp_path / "out"
    _zip(archive, [("project/src/app.py", "print('safe')"), ("project/README.md", "hello")])

    count = extract_source_archive(archive, target, strip_root=True)

    assert count == 2
    assert (target / "src/app.py").read_text() == "print('safe')"
    assert (target / "README.md").read_text() == "hello"


@pytest.mark.parametrize("name", ["../escape.txt", "/absolute.txt", "C:/escape.txt", "folder/D:stream.txt"])
def test_rejects_traversal_absolute_and_windows_stream_paths(tmp_path, name):
    archive = tmp_path / "unsafe.zip"
    _zip(archive, [(name, "bad")])

    with pytest.raises(UnsafeArchiveError):
        extract_source_archive(archive, tmp_path / "out")


def test_rejects_symlink_entries(tmp_path):
    archive = tmp_path / "link.zip"
    info = zipfile.ZipInfo("project/link")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr(info, "../../outside")

    with pytest.raises(UnsafeArchiveError, match="special file"):
        extract_source_archive(archive, tmp_path / "out")


def test_rejects_archive_with_excessive_expanded_size(tmp_path, monkeypatch):
    import app.archive_safety as safety

    monkeypatch.setattr(safety, "MAX_TOTAL_UNCOMPRESSED_BYTES", 10)
    archive = tmp_path / "large.zip"
    _zip(archive, [("one.txt", "123456"), ("two.txt", "abcdef")])

    with pytest.raises(UnsafeArchiveError, match="100 MB"):
        extract_source_archive(archive, tmp_path / "out")


def test_health_endpoint_reports_current_release_and_security_headers():
    from fastapi.testclient import TestClient
    from app.main import app

    response = TestClient(app).get("/api/health")
    assert response.status_code == 200
    assert response.json()["version"] == "4.0.0"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"


def test_version_endpoint_reports_release_and_safe_source_handling():
    from fastapi.testclient import TestClient
    from app.main import app

    response = TestClient(app).get("/api/version")
    assert response.status_code == 200
    assert response.json()["version"] == "4.0.0"
    assert response.json()["source_execution"] is False


def test_readiness_endpoint_checks_database():
    from fastapi.testclient import TestClient
    from app.main import app

    response = TestClient(app).get("/api/health/ready")
    assert response.status_code == 200
    assert response.json()["checks"]["database"] == "ok"
