"""Railway volume ownership: root prepares /data, app runs as mahd.

A fresh Railway volume mounted at /data hides the image's ownership, so
the non-root app user could not open SQLite (unable to open database
file). The entrypoint must chown only the needed volume paths, drop
privileges, and exec uvicorn as mahd -- never run the app as root and
never use a broad chmod.
"""
import importlib.util
import os
import stat
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _entrypoint():
    spec = importlib.util.spec_from_file_location(
        "docker_entrypoint", ROOT / "docker-entrypoint.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_prepare_data_dirs_chowns_only_volume_paths(tmp_path, monkeypatch):
    entry = _entrypoint()
    data = tmp_path / "data"
    backups = data / "backups"
    backups.mkdir(parents=True)
    db_file = data / "mahd.db"
    db_file.write_bytes(b"db")
    (data / "mahd.db-wal").write_bytes(b"wal")
    (data / "mahd.db.bak-20260101").write_bytes(b"bak")
    (backups / "old.db.enc").write_bytes(b"enc")
    unrelated = data / "unrelated.txt"
    unrelated.write_text("keep")

    calls = []
    monkeypatch.setattr(entry, "DATA_ROOT", str(data))
    monkeypatch.setattr(entry.os, "chown",
                        lambda path, uid, gid, follow_symlinks=True:
                        calls.append((path, uid, gid)))

    touched = entry.prepare_data_dirs(
        10001, 10001,
        environ={"DB_PATH": str(db_file), "MAHD_BACKUP_DIR": str(backups)})

    assert {Path(p).name for p in touched} == {
        "data", "backups", "mahd.db", "mahd.db-wal",
        "mahd.db.bak-20260101", "old.db.enc"}
    assert str(unrelated) not in touched
    assert all(uid == gid == 10001 for _, uid, gid in calls)
    assert stat.S_IMODE(os.stat(data).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(backups).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(db_file).st_mode) == 0o600


def test_prepare_data_dirs_ignores_db_path_outside_volume(tmp_path, monkeypatch):
    entry = _entrypoint()
    data = tmp_path / "data"
    outside = tmp_path / "elsewhere" / "mahd.db"
    outside.parent.mkdir(parents=True)
    outside.write_bytes(b"db")
    monkeypatch.setattr(entry, "DATA_ROOT", str(data))
    monkeypatch.setattr(entry.os, "chown", lambda *a, **k: None)

    touched = entry.prepare_data_dirs(
        10001, 10001,
        environ={"DB_PATH": str(outside),
                 "MAHD_BACKUP_DIR": str(tmp_path / "outside-backups")})

    assert touched == [str(data)]
    assert not (tmp_path / "outside-backups").exists()


def test_drop_privileges_sets_gid_before_uid_and_refuses_root(monkeypatch):
    entry = _entrypoint()
    order = []

    class Record:
        pw_uid = 10001
        pw_gid = 10001
        pw_dir = "/home/mahd"

    monkeypatch.setattr(entry.pwd, "getpwnam", lambda user: Record())
    monkeypatch.setattr(entry.os, "initgroups",
                        lambda user, gid: order.append(("initgroups", user, gid)))
    monkeypatch.setattr(entry.os, "setgid",
                        lambda gid: order.append(("setgid", gid)))
    monkeypatch.setattr(entry.os, "setuid",
                        lambda uid: order.append(("setuid", uid)))
    monkeypatch.setattr(entry.os, "geteuid", lambda: 10001)
    monkeypatch.setattr(entry.os, "getuid", lambda: 10001)
    monkeypatch.setattr(entry.os, "umask", lambda mask: order.append(("umask", mask)))

    entry.drop_privileges("mahd")
    assert order == [("initgroups", "mahd", 10001), ("setgid", 10001),
                     ("setuid", 10001), ("umask", 0o027)]
    assert os.environ["USER"] == "mahd"


def test_dockerfile_entrypoint_drops_privileges_without_broad_chmod():
    dockerfile = (ROOT / "Dockerfile").read_text()
    entrypoint = (ROOT / "docker-entrypoint.py").read_text()

    assert 'ENTRYPOINT ["python3", "/usr/local/bin/docker-entrypoint.py"]' in dockerfile
    assert "exec uvicorn main:app" in dockerfile
    assert "USER root" not in dockerfile
    # Root is only the entrypoint's starting point; it must hand over the
    # volume and drop to mahd before exec'ing the app command.
    assert 'APP_USER = "mahd"' in entrypoint
    assert "prepare_data_dirs(record.pw_uid, record.pw_gid)" in entrypoint
    assert "drop_privileges(APP_USER)" in entrypoint
    assert entrypoint.index("drop_privileges(APP_USER)") < entrypoint.index("os.execvp")
    for broad in ("chmod 777", "chmod -R", "chown -R", "0o777"):
        assert broad not in dockerfile
        assert broad not in entrypoint
