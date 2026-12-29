"""Run from the repository root with python -m scripts.stage."""
import os
from pathlib import Path
import subprocess
import sys
import uuid

import psycopg
from psycopg import sql

ROOT = Path(".local/stage")
BIN = Path(".local/pgsql/bin")
HOST = "127.0.0.1"
PORT = 55433
DB = "sc_stage"


def secret(name):
    return (ROOT / f"{name}.pw").read_text().strip()


def connect(role, db=DB):
    return psycopg.connect(host=HOST, port=PORT, dbname=db, user=role,
                           password=secret(role.removeprefix("stage_")), autocommit=True)


def configure(role):
    os.environ.update(DB_NAME=DB, DB_HOST=HOST, DB_PORT=str(PORT), DB_USER="stage_" + role,
                      DB_PASSWORD=secret(role), JWT_SECRET_KEY=secret("jwt"),
                      SC_ORIGIN="https://127.0.0.1:8443", SC_STAGE="1")


def prepare():
    with connect("stage_admin", "postgres") as admin:
        if Path(admin.execute("show data_directory").fetchone()[0]).resolve() != (ROOT / "data").resolve():
            raise SystemExit("Unexpected PostgreSQL cluster")
        for role in ("stage_migrator", "stage_runtime"):
            if not admin.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone():
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(secret(role.removeprefix("stage_")))))
        if not admin.execute("SELECT 1 FROM pg_database WHERE datname=%s", (DB,)).fetchone():
            admin.execute("CREATE DATABASE sc_stage OWNER stage_migrator")
        admin.execute("REVOKE ALL ON DATABASE sc_stage FROM PUBLIC")
        admin.execute("GRANT CONNECT ON DATABASE sc_stage TO stage_runtime")
    configure("migrator")
    from alembic import command
    from alembic.config import Config
    command.upgrade(Config("alembic.ini"), "head")
    with connect("stage_migrator") as db:
        db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        db.execute("GRANT USAGE ON SCHEMA public TO stage_runtime")
        db.execute("GRANT SELECT, INSERT ON users, scans, consent_records TO stage_runtime")
        db.execute("GRANT USAGE ON SEQUENCE users_id_seq, scans_id_seq, consent_records_id_seq TO stage_runtime")
    with connect("stage_runtime") as db:
        assert db.execute("SELECT has_schema_privilege('public','CREATE'), has_table_privilege('users','DELETE'), has_table_privilege('scans','UPDATE')").fetchone() == (False, False, False)
        print("Runtime privileges verified")


def restore_check():
    name = "sc_restore_" + uuid.uuid4().hex[:12]
    dump = ROOT / (name + ".dump")
    env = dict(os.environ, PGPASSWORD=secret("migrator"))
    flags = ["-h", HOST, "-p", str(PORT), "-U", "stage_migrator", "-w"]
    subprocess.run([BIN / "pg_dump.exe", *flags, "-Fc", "-f", dump, DB], env=env, check=True)
    with connect("stage_admin", "postgres") as admin:
        admin.execute(sql.SQL("CREATE DATABASE {} OWNER stage_migrator").format(sql.Identifier(name)))
        admin.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    subprocess.run([BIN / "pg_restore.exe", *flags, "-d", name, "--exit-on-error", dump], env=env, check=True)
    with connect("stage_migrator") as source, connect("stage_migrator", name) as restored:
        for table in ("users", "consent_records", "scans", "alembic_version"):
            query = sql.SQL("SELECT * FROM {} ORDER BY 1").format(sql.Identifier(table))
            rows = source.execute(query).fetchall()
            assert rows == restored.execute(query).fetchall()
            print(table, len(rows))


def serve():
    configure("runtime")
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=8443, proxy_headers=False,
                ssl_keyfile=str(ROOT / "server.key"), ssl_certfile=str(ROOT / "server.crt"))


if __name__ == "__main__":
    {"prepare": prepare, "serve": serve, "restore": restore_check}[sys.argv[1]]()
