"""Prepare only the project-owned PostgreSQL cluster."""
from pathlib import Path
import secrets
import subprocess

from dotenv import dotenv_values
import psycopg
from psycopg import sql


def main():
    local = Path(".local")
    binary = local / "pgsql" / "bin"
    data = local / "data"
    password = local / "admin.pw"
    cfg = dotenv_values(".env")
    if not (binary / "initdb.exe").exists():
        raise SystemExit("Install PostgreSQL 17 binaries under .local/pgsql or provision the local database manually.")
    if not data.exists():
        with password.open("x", encoding="ascii") as output:
            output.write(secrets.token_urlsafe(48))
        subprocess.run([
            binary / "initdb.exe", "-D", data, "-U", "sc_admin",
            f"--pwfile={password}", "--auth=scram-sha-256",
            "--encoding=UTF8", "--locale=C",
        ], check=True)
    if not (data / "PG_VERSION").exists() or not password.exists():
        raise SystemExit("Incomplete local cluster. Check .local/data and .local/admin.pw.")
    ctl = binary / "pg_ctl.exe"
    status = subprocess.run([ctl, "status", "-D", data], capture_output=True)
    if status.returncode == 3:
        subprocess.run([ctl, "-D", data, "-l", local / "postgres.log",
                        "-o", "-h 127.0.0.1 -p 55432", "-w", "start"], check=True)
    elif status.returncode:
        raise SystemExit("Cannot determine local PostgreSQL status.")
    with psycopg.connect(host="127.0.0.1", port=55432, dbname="postgres",
                         user="sc_admin", password=password.read_text(),
                         autocommit=True) as db:
        directory = Path(db.execute("SHOW data_directory").fetchone()[0])
        if directory.resolve() != data.resolve():
            raise SystemExit("Unexpected PostgreSQL cluster on port 55432.")
        if not db.execute("SELECT 1 FROM pg_roles WHERE rolname='securecheck'").fetchone():
            db.execute(sql.SQL(
                "CREATE ROLE securecheck LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}"
            ).format(sql.Literal(cfg["DB_PASSWORD"])))
        for name in ("securecheck", "securecheck_test"):
            if not db.execute("SELECT 1 FROM pg_database WHERE datname=%s", (name,)).fetchone():
                db.execute(sql.SQL("CREATE DATABASE {} OWNER securecheck").format(sql.Identifier(name)))
                db.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))


if __name__ == "__main__":
    main()
