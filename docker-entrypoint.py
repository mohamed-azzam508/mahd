#!/usr/bin/env python3
"""Prepare the persistent volume, then run Mahd as the unprivileged user.

Railway mounts a fresh volume over /data after the image is built, so the
ownership set in the Dockerfile is hidden by the mount and the volume root
is typically root-owned. The container therefore starts as root only long
enough for this entrypoint to hand /data (and its backups directory) to the
``mahd`` user; it then drops privileges irreversibly and execs the app
command, so uvicorn itself never runs as root.

Ownership changes are deliberately narrow: only /data, /data/backups, the
configured SQLite file (when it lives under /data) and its sidecar/backup
siblings, and direct entries of the backups directory. No broad chmod and
no recursive chown of the whole volume.
"""

import os
import pwd
import sys

APP_USER = "mahd"
DATA_ROOT = "/data"
DEFAULT_BACKUP_DIR = "/data/backups"
SQLITE_SIDECARS = ("-wal", "-shm", "-journal")


def _is_within(path, root=None):
    path = os.path.abspath(path)
    root = os.path.abspath(DATA_ROOT if root is None else root)
    return path == root or path.startswith(root + os.sep)


def _chown_path(path, uid, gid, mode=None):
    """Chown one existing non-symlink path; optionally tighten its mode."""
    if os.path.islink(path) or not os.path.lexists(path):
        return False
    os.chown(path, uid, gid, follow_symlinks=False)
    if mode is not None:
        # Symlinks were excluded above; Linux os.chmod has no
        # follow_symlinks=False support.
        os.chmod(path, mode)
    return True


def prepare_data_dirs(uid, gid, environ=None):
    """Create/chown only the volume paths Mahd needs. Returns paths touched."""
    environ = os.environ if environ is None else environ
    touched = []

    backup_dir = environ.get("MAHD_BACKUP_DIR") or DEFAULT_BACKUP_DIR
    dirs = [DATA_ROOT]
    if _is_within(backup_dir):
        dirs.append(os.path.abspath(backup_dir))

    for directory in dirs:
        os.makedirs(directory, exist_ok=True)
        if _chown_path(directory, uid, gid, mode=0o700):
            touched.append(directory)

    # Existing backups created by an earlier root-run container would
    # otherwise stay unreadable; hand over direct entries only.
    if _is_within(backup_dir) and os.path.isdir(backup_dir):
        for name in os.listdir(backup_dir):
            entry = os.path.join(backup_dir, name)
            if _chown_path(entry, uid, gid):
                touched.append(entry)

    db_path = environ.get("DB_PATH") or ""
    if db_path and db_path != ":memory:" and not db_path.startswith("file:"):
        db_path = os.path.abspath(db_path)
        if _is_within(db_path):
            parent = os.path.dirname(db_path)
            os.makedirs(parent, exist_ok=True)
            if parent != DATA_ROOT and _chown_path(parent, uid, gid, mode=0o700):
                touched.append(parent)
            candidates = [db_path] + [db_path + suffix for suffix in SQLITE_SIDECARS]
            # Pre-migration copies main.db() makes next to the database.
            prefix = os.path.basename(db_path) + ".bak-"
            if os.path.isdir(parent):
                candidates += [
                    os.path.join(parent, name)
                    for name in os.listdir(parent)
                    if name.startswith(prefix)
                ]
            for candidate in candidates:
                if _chown_path(candidate, uid, gid, mode=0o600):
                    touched.append(candidate)
    return touched


def drop_privileges(user=APP_USER):
    """Irreversibly switch from root to the app user."""
    record = pwd.getpwnam(user)
    os.initgroups(user, record.pw_gid)
    os.setgid(record.pw_gid)
    os.setuid(record.pw_uid)
    if os.geteuid() == 0 or os.getuid() == 0:
        raise RuntimeError("refusing to run the application as root")
    os.environ["HOME"] = record.pw_dir
    os.environ["USER"] = user
    os.environ["LOGNAME"] = user
    os.umask(0o027)
    return record


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if os.geteuid() == 0:
        record = pwd.getpwnam(APP_USER)
        prepare_data_dirs(record.pw_uid, record.pw_gid)
        drop_privileges(APP_USER)
    if not argv:
        argv = ["sh", "-c",
                "exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    main()
