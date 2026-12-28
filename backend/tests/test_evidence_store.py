"""Evidence is hashed at intake, kept unchanged, and can be verified."""
import hashlib
import io
import os
import stat

import pytest

from app.evidence_store import EvidenceStore, record_path, safe_filename, verify

BODY = b"collection" * 1000


@pytest.mark.parametrize("name,expected", [
    ("../../app/main.py", "main.py"), (r"C:\x\case.zip", "case.zip"),
    ("..", "upload.bin"), ("", "upload.bin"), (None, "upload.bin"), ("a\x00\n.zip", "a.zip")])
def test_client_cannot_choose_the_path(name, expected):
    assert safe_filename(name) == expected


def test_upload_is_hashed_and_kept_read_only(tmp_path):
    path, rec = EvidenceStore(tmp_path).receive(io.BytesIO(BODY), "case.zip")
    assert rec["sha256"] == hashlib.sha256(BODY).hexdigest()
    assert rec["md5"] == hashlib.md5(BODY).hexdigest() and rec["size_bytes"] == len(BODY)
    assert path.read_bytes() == BODY and path.parent.name == rec["sha256"]
    assert not stat.S_IMODE(os.stat(path).st_mode) & 0o222
    assert list((tmp_path / "uploads").iterdir()) == []
    assert verify(rec)["status"] == "unchanged"


def test_same_upload_twice_and_change_detected(tmp_path):
    store = EvidenceStore(tmp_path)
    path, rec = store.receive(io.BytesIO(BODY), "case.zip")
    assert store.receive(io.BytesIO(BODY), "case.zip")[0] == path
    path.chmod(0o644)
    path.write_bytes(BODY + b"!")
    assert verify(rec)["status"] == "changed"
    path.unlink()
    assert verify(rec)["status"] == "missing"


def test_without_retention_only_the_hash_stays(tmp_path):
    store = EvidenceStore(tmp_path, retain=False)
    path, rec = store.receive(io.BytesIO(BODY), "case.zip")
    assert path.exists()
    store.discard_working_copy(path)
    assert not path.exists() and rec["sha256"] and verify(rec)["status"] == "missing"


def test_folder_reports_changed_and_new_files(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.json").write_text("1")
    (tmp_path / "sub" / "b.json").write_text("2")
    rec = record_path(tmp_path, "collections folder")
    assert rec["file_count"] == 2 and verify(rec)["status"] == "unchanged"
    (tmp_path / "sub" / "b.json").write_text("3")
    (tmp_path / "c.json").write_text("4")
    assert verify(rec)["changed_files"] == ["sub/b.json", "c.json (new file)"]


def test_all_segments_of_a_split_image(tmp_path):
    for ext in ("E01", "E02", "txt"):
        (tmp_path / f"disk.{ext}").write_text(ext)
    rec = record_path(tmp_path / "disk.E01", "images folder")
    assert [f["path"] for f in rec["files"]] == ["disk.E01", "disk.E02"]
    assert verify(rec)["status"] == "unchanged"
