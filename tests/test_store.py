"""Case store: content-addressed intake, crash recovery, reviews across re-analysis, deletion,
migration, backup and the audit chain (plan C001, C013, C016, T001-T003, T039, T052-T054)."""

import json
import os
import sqlite3
import stat
import zipfile

import pytest

from binarylens.errors import InvalidArgument, IsolationRequired, LimitExceeded, NotFound, StorageError
from binarylens.findings import findings_for
from binarylens.service import analysis_view, analyze_artifact, retry_job, review_finding
from binarylens.store import SCHEMA_V1, Store, restore_backup, verify_backup

MAX = 64 * 1024 * 1024


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "ws")
    yield s
    s.close()


@pytest.mark.tid("T001")
def test_same_bytes_twice_is_one_blob_two_artifacts(store, tmp_path, sample_bytes):
    f = tmp_path / "a.exe"
    f.write_bytes(sample_bytes["hello-win64.exe"])
    c = store.create_case("t")
    a1, a2 = store.import_file(c, f, MAX), store.import_file(c, f, MAX, display_name="copy.exe")
    assert a1 != a2
    assert store.db.execute("SELECT COUNT(*) FROM blobs").fetchone()[0] == 1
    blob = store.blob_path(a1)
    assert blob == store.blob_path(a2) and not os.stat(blob).st_mode & stat.S_IWUSR


@pytest.mark.tid("T002")
def test_oversize_symlink_and_special_files_are_refused(store, tmp_path):
    c = store.create_case("t")
    big = tmp_path / "big.bin"
    big.write_bytes(b"\0" * 2048)
    with pytest.raises(LimitExceeded):
        store.import_file(c, big, 1024)
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(big)
    except OSError:  # Windows without the symlink privilege
        link = None
    if link is not None:
        with pytest.raises(InvalidArgument):
            store.import_file(c, link, MAX)
    with pytest.raises(InvalidArgument):
        store.import_file(c, tmp_path, MAX)  # a directory
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        with pytest.raises(InvalidArgument):
            store.import_file(c, fifo, MAX)
    assert store.db.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0] == 0
    assert not [p for p in store.blob_dir.rglob("*") if p.is_file()]  # no staging files left behind


def test_display_names_are_cleaned(store):
    c = store.create_case("t")
    aid = store.import_bytes(c, "..\\evil/\x1b[31mname.exe", b"MZ" + b"\0" * 64, MAX)
    assert store.artifact(aid)["display_name"] == "?[31mname.exe"


def test_unknown_origin_is_stored_but_never_parsed(store, sample_bytes):
    c = store.create_case("t")
    aid = store.import_bytes(c, "x.exe", sample_bytes["hello-win64.exe"], MAX, origin="unknown")
    with pytest.raises(IsolationRequired) as e:
        analyze_artifact(store, aid)
    assert e.value.exit_code == 5
    assert store.analyses(artifact_id=aid) == []
    (job,) = store.jobs()
    assert job["status"] == "REFUSED"
    with pytest.raises(InvalidArgument):
        store.import_bytes(c, "y", b"x", MAX, origin="somewhere")


@pytest.mark.tid("T003", "T052")
def test_work_left_running_by_a_crash_becomes_interrupted_and_can_be_retried(tmp_path, sample_bytes):
    s = Store(tmp_path / "ws")
    c = s.create_case("t")
    aid = s.import_bytes(c, "h.exe", sample_bytes["hello-win64.exe"], MAX)
    job = s.create_job(aid)
    s.update_job(job, "RUNNING", attempt=True)
    s.start_analysis(aid, "p" * 64, job)
    s.close()  # simulated crash: process gone mid-analysis

    s2 = Store(tmp_path / "ws")
    (an,) = s2.analyses(artifact_id=aid)
    assert an["status"] == "INTERRUPTED"
    assert s2.job(job)["status"] == "INTERRUPTED"
    with pytest.raises(NotFound):
        s2.analysis(an["id"])  # no half-written result is ever served
    new = retry_job(s2, job)
    assert s2.analysis(new)["status"] in ("COMPLETE", "PARTIAL")
    assert s2.job(job)["status"] == "DONE"
    with pytest.raises(InvalidArgument):
        retry_job(s2, job)  # DONE jobs are not retried
    assert s2.doctor()["ok"]
    s2.close()


@pytest.mark.tid("T039")
def test_reviews_survive_reanalysis_and_keep_history(store, sample_bytes):
    c = store.create_case("t")
    aid = store.import_bytes(c, "v2.exe", sample_bytes["hello-win64-v2.exe"], MAX)
    first = analyze_artifact(store, aid)
    keys = [f["key"] for f in findings_for(store.analysis(first)["result"])]
    assert keys
    review_finding(store, first, keys[0], "ACKNOWLEDGED")
    with pytest.raises(InvalidArgument):
        review_finding(store, first, keys[1], "DISMISSED")  # dismissing needs a reason
    review_finding(store, first, keys[1], "DISMISSED", "expected for this build")
    review_finding(store, first, keys[1], "UNREVIEWED")
    review_finding(store, first, keys[1], "DISMISSED", "re-checked")

    second = analyze_artifact(store, aid)
    view = analysis_view(store, second)
    states = {f["key"]: f["review"] for f in view["findings"]}
    assert states[keys[0]] == "ACKNOWLEDGED" and states[keys[1]] == "DISMISSED"
    hist = store.reviews(aid)[keys[1]]["history"]
    assert [h["state"] for h in hist] == ["DISMISSED", "UNREVIEWED", "DISMISSED"]
    assert view["review_counts"]["ACKNOWLEDGED"] == 1


def test_a_changed_finding_asks_for_review_again():
    from binarylens.findings import with_reviews

    f = [{"key": "rule:x", "value_digest": "new"}]
    r = {"rule:x": {"state": "DISMISSED", "reason": "ok", "value_digest": "old", "history": []}}
    assert with_reviews(f, r)[0]["review"] == "NEEDS_REVIEW"
    r["rule:x"]["value_digest"] = "new"
    assert with_reviews(f, r)[0]["review"] == "DISMISSED"


def test_review_input_is_validated(store, sample_bytes):
    c = store.create_case("t")
    aid = store.import_bytes(c, "h.exe", sample_bytes["hello-win64.exe"], MAX)
    for bad in [
        ("k", "MAYBE", None),
        ("", "ACKNOWLEDGED", None),
        ("k" * 301, "ACKNOWLEDGED", None),
        ("k", "DISMISSED", "a\x07b"),
    ]:
        with pytest.raises(InvalidArgument):
            store.set_review(aid, bad[0], bad[1], "d", bad[2])


@pytest.mark.tid("T054")
def test_deleting_a_case_keeps_blobs_other_cases_use(store, sample_bytes):
    a, b = store.create_case("a"), store.create_case("b")
    shared = sample_bytes["hello-win64.exe"]
    only_a = sample_bytes["hello-linux-x64"]
    ia = store.import_bytes(a, "s.exe", shared, MAX)
    store.import_bytes(a, "l", only_a, MAX)
    ib = store.import_bytes(b, "s.exe", shared, MAX)
    analyze_artifact(store, ia)
    out = store.delete_case(a)
    assert out == {"artifacts": 2, "analyses": 1, "blobs_removed": 1, "blobs_kept": 1}
    assert store.blob_path(ib).exists()
    assert len([p for p in store.blob_dir.rglob("*") if p.is_file()]) == 1
    with pytest.raises(NotFound):
        store.case(a)
    assert store.doctor()["ok"]


@pytest.mark.tid("T054")
def test_v1_workspace_migrates_with_a_backup(tmp_path):
    home = tmp_path / "old"
    (home / "blobs").mkdir(parents=True)
    db = sqlite3.connect(home / "binarylens.db")
    db.executescript(SCHEMA_V1)
    db.execute("INSERT INTO meta VALUES('schema_version','1')")
    db.execute("INSERT INTO cases(label, created_at) VALUES('legacy', '2026-01-01T00:00:00Z')")
    db.commit()
    db.close()
    s = Store(home)
    assert s.schema_version() == 2 and s.migrated_from == 1
    assert [r["label"] for r in s.cases()] == ["legacy"]
    assert list(home.glob("binarylens.db.pre-v2-*.bak"))
    assert s.verify_audit()["ok"]
    s.close()


def test_newer_schema_is_refused_unchanged(tmp_path):
    s = Store(tmp_path / "ws")
    with s.db:
        s.db.execute("UPDATE meta SET value='99' WHERE key='schema_version'")
    s.close()
    with pytest.raises(StorageError):
        Store(tmp_path / "ws")


def test_audit_chain_detects_tampering(store):
    store.create_case("one")
    store.create_case("two")
    assert store.verify_audit()["ok"]
    with store.db:
        store.db.execute('UPDATE audit SET detail_json=\'{"label":"edited"}\' WHERE id=1')
    v = store.verify_audit()
    assert not v["ok"] and v["first_bad_id"] == 1
    assert not store.doctor()["ok"]


def test_doctor_finds_a_changed_blob(store, sample_bytes):
    c = store.create_case("t")
    aid = store.import_bytes(c, "h.exe", sample_bytes["hello-win64.exe"], MAX)
    p = store.blob_dir / store.artifact(aid)["relative_key"]
    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    p.write_bytes(b"tampered")
    d = store.doctor()
    assert not d["ok"] and d["blobs_mismatched"]
    with pytest.raises(Exception):
        store.blob_path(aid)  # reading a changed blob is refused


@pytest.mark.tid("T053")
def test_backup_verify_restore_round_trip(tmp_path, sample_bytes):
    s = Store(tmp_path / "ws")
    c = s.create_case("t")
    aid = s.import_bytes(c, "h.exe", sample_bytes["hello-win64.exe"], MAX)
    an = analyze_artifact(s, aid)
    out = s.backup(tmp_path / "b.zip")
    assert out["files"] == 2
    with pytest.raises(InvalidArgument):
        s.backup(tmp_path / "b.zip")  # never overwrites
    s.close()
    assert verify_backup(tmp_path / "b.zip")["ok"]
    r = restore_backup(tmp_path / "b.zip", tmp_path / "restored")
    assert r["doctor_ok"]
    s2 = Store(tmp_path / "restored")
    assert s2.analysis(an)["result_digest"]
    s2.close()
    with pytest.raises(InvalidArgument):
        restore_backup(tmp_path / "b.zip", tmp_path / "restored")  # target not empty


@pytest.mark.tid("T053")
def test_corrupt_or_foreign_backups_are_rejected(tmp_path, sample_bytes):
    s = Store(tmp_path / "ws")
    s.import_bytes(s.create_case("t"), "h.exe", sample_bytes["hello-win64.exe"], MAX)
    s.backup(tmp_path / "b.zip")
    s.close()

    tampered = tmp_path / "t.zip"
    with zipfile.ZipFile(tmp_path / "b.zip") as src, zipfile.ZipFile(tampered, "w") as dst:
        for n in src.namelist():
            data = src.read(n)
            dst.writestr(n, data + b"x" if n.startswith("blobs/") else data)
    v = verify_backup(tampered)
    assert not v["ok"] and any("digest mismatch" in p for p in v["problems"])
    with pytest.raises(StorageError):
        restore_backup(tampered, tmp_path / "r1")

    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("manifest.json", json.dumps({"format": "binarylens-backup", "files": {"../x": {"sha256": "0"}}}))
    assert any("unsafe path" in p for p in verify_backup(evil)["problems"])
    (tmp_path / "junk.zip").write_bytes(b"not a zip")
    assert verify_backup(tmp_path / "junk.zip")["ok"] is False
    assert not (tmp_path / "r1").exists()
