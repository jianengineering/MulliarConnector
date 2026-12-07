
import hashlib
import hmac
import re
import sqlite3
import time
import uuid

from contextlib import contextmanager
from pathlib import Path

import uvicorn

from fastapi import (
    FastAPI,
    Depends,
    File,
    UploadFile,
    HTTPException,
)

from fastapi.responses import Response
from fastapi.security import APIKeyHeader
from pydantic import BaseModel


# ==========================================
# MULLIARCONNECTOR - PROOF OF CONCEPT
# A.R Systems
# Version 0.1
# ==========================================


# ==========================================
# CONFIGURATION
# ==========================================

HOST = "0.0.0.0"
PORT = 8085

DEVICE_ID = "SAW-01"

OPERATOR_KEY = "op"
DEVICE_KEY = "dev"

POLL_SECONDS = 5
OFFLINE_TIMEOUT = 20

MAX_FILE_SIZE = 2 * 1024 * 1024

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "mulliar.sqlite3"


# ==========================================
# FASTAPI
# ==========================================

app = FastAPI(
    title="MulliarConnector PoC",
    description=(
        "Wireless USB file transfer "
        "for aluminum cutting machines"
    ),
    version="0.1.0",
)


# ==========================================
# DATABASE
# ==========================================

@contextmanager
def database():

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=10,
    )

    connection.row_factory = sqlite3.Row

    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database():

    with database() as connection:

        connection.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                data BLOB NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at INTEGER NOT NULL,
                published_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS device (
                id TEXT PRIMARY KEY,
                last_seen INTEGER NOT NULL
            );
        """)


initialize_database()


# ==========================================
# AUTHENTICATION
# ==========================================

operator_header = APIKeyHeader(
    name="X-Operator-Key",
    scheme_name="Operator",
    auto_error=False,
)

device_header = APIKeyHeader(
    name="X-Device-Key",
    scheme_name="Device",
    auto_error=False,
)


def require_operator(
    key: str = Depends(operator_header),
):

    if not key or not hmac.compare_digest(
        key.encode(),
        OPERATOR_KEY.encode(),
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid operator key",
        )


def require_device(
    key: str = Depends(device_header),
):

    if not key or not hmac.compare_digest(
        key.encode(),
        DEVICE_KEY.encode(),
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid device key",
        )


# ==========================================
# HELPERS
# ==========================================

JOB_FIELDS = """
    id,
    filename,
    size,
    sha256,
    status,
    created_at,
    published_at
"""


def update_device_status(connection):

    connection.execute(
        """
        INSERT INTO device (id, last_seen)
        VALUES (?, ?)
        ON CONFLICT(id)
        DO UPDATE SET last_seen=excluded.last_seen
        """,
        (
            DEVICE_ID,
            int(time.time()),
        ),
    )


# ==========================================
# ROOT
# ==========================================

@app.get("/")
def root():

    return {
        "project": "MulliarConnector PoC",
        "version": "0.1.0",
        "backend": "online",
        "device_id": DEVICE_ID,
        "documentation": "/docs",
    }


# ==========================================
# SYSTEM STATUS
# ==========================================

@app.get(
    "/api/status",
    dependencies=[Depends(require_operator)],
)
def get_status():

    with database() as connection:

        device = connection.execute(
            """
            SELECT last_seen
            FROM device
            WHERE id = ?
            """,
            (DEVICE_ID,),
        ).fetchone()

        queued = connection.execute(
            """
            SELECT COUNT(*)
            FROM jobs
            WHERE status = 'queued'
            """
        ).fetchone()[0]

        published = connection.execute(
            """
            SELECT COUNT(*)
            FROM jobs
            WHERE status = 'published'
            """
        ).fetchone()[0]

    last_seen = (
        device["last_seen"]
        if device
        else None
    )

    online = (
        last_seen is not None
        and time.time() - last_seen
        < OFFLINE_TIMEOUT
    )

    return {
        "backend": "online",
        "device_id": DEVICE_ID,
        "device_online": online,
        "last_seen": last_seen,
        "queued": queued,
        "published": published,
        "poll_seconds": POLL_SECONDS,
    }


# ==========================================
# UPLOAD FILE
# ==========================================

@app.post(
    "/api/jobs",
    status_code=201,
    dependencies=[Depends(require_operator)],
)
def upload_file(
    file: UploadFile = File(...),
):

    filename = (file.filename or "").upper()

    if not re.fullmatch(
        r"[A-Z0-9_-]{1,40}\.(DAT|DATA)",
        filename,
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                "Only .DAT and .DATA files "
                "are supported"
            ),
        )

    data = file.file.read(MAX_FILE_SIZE + 1)

    if not data:
        raise HTTPException(
            status_code=400,
            detail="File is empty",
        )

    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="Maximum file size is 2 MiB",
        )

    job_id = uuid.uuid4().hex
    checksum = hashlib.sha256(data).hexdigest()
    created_at = int(time.time())

    with database() as connection:

        connection.execute(
            """
            INSERT INTO jobs (
                id,
                filename,
                size,
                sha256,
                data,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job_id,
                filename,
                len(data),
                checksum,
                data,
                "queued",
                created_at,
            ),
        )

    return {
        "id": job_id,
        "filename": filename,
        "size": len(data),
        "sha256": checksum,
        "status": "queued",
        "created_at": created_at,
    }


# ==========================================
# LIST FILES
# ==========================================

@app.get(
    "/api/jobs",
    dependencies=[Depends(require_operator)],
)
def list_files():

    with database() as connection:

        rows = connection.execute(
            f"""
            SELECT {JOB_FIELDS}
            FROM jobs
            ORDER BY created_at DESC, rowid DESC
            """
        ).fetchall()

    return [dict(row) for row in rows]


# ==========================================
# GET FILE INFORMATION
# ==========================================

@app.get(
    "/api/jobs/{job_id}",
    dependencies=[Depends(require_operator)],
)
def get_file(job_id: str):

    with database() as connection:

        row = connection.execute(
            f"""
            SELECT {JOB_FIELDS}
            FROM jobs
            WHERE id = ?
            """,
            (job_id,),
        ).fetchone()

    if not row:
        raise HTTPException(
            status_code=404,
            detail="File not found",
        )

    return dict(row)


# ==========================================
# CANCEL QUEUED FILE
# ==========================================

@app.delete(
    "/api/jobs/{job_id}",
    dependencies=[Depends(require_operator)],
)
def delete_file(job_id: str):

    with database() as connection:

        result = connection.execute(
            """
            DELETE FROM jobs
            WHERE id = ?
            AND status = 'queued'
            """,
            (job_id,),
        )

        if result.rowcount == 0:
            raise HTTPException(
                status_code=409,
                detail=(
                    "File does not exist or "
                    "has already been claimed "
                    "by the device"
                ),
            )

    return {
        "deleted": True,
        "id": job_id,
    }


# ==========================================
# ARDUINO HEARTBEAT
# ==========================================

@app.post(
    "/api/device/heartbeat",
    dependencies=[Depends(require_device)],
)
def heartbeat():

    with database() as connection:

        update_device_status(connection)

    return {
        "success": True,
        "device_id": DEVICE_ID,
        "server_time": int(time.time()),
    }


# ==========================================
# ARDUINO - GET NEXT FILE
# ==========================================

@app.get(
    "/api/device/next",
    dependencies=[Depends(require_device)],
)
def next_file():

    with database() as connection:

        update_device_status(connection)

        # Resume an interrupted transfer first.
        row = connection.execute(
            f"""
            SELECT {JOB_FIELDS}
            FROM jobs
            WHERE status = 'claimed'
            ORDER BY created_at, rowid
            LIMIT 1
            """
        ).fetchone()

        if not row:

            row = connection.execute(
                f"""
                SELECT {JOB_FIELDS}
                FROM jobs
                WHERE status = 'queued'
                ORDER BY created_at, rowid
                LIMIT 1
                """
            ).fetchone()

            if row:
                connection.execute(
                    """
                    UPDATE jobs
                    SET status = 'claimed'
                    WHERE id = ?
                    """,
                    (row["id"],),
                )

    if not row:

        return {
            "device_id": DEVICE_ID,
            "job": None,
            "poll_seconds": POLL_SECONDS,
        }

    job = dict(row)
    job["status"] = "claimed"

    job["download_url"] = (
        f"/api/device/files/{job['id']}"
    )

    return {
        "device_id": DEVICE_ID,
        "job": job,
        "poll_seconds": POLL_SECONDS,
    }


# ==========================================
# ARDUINO - DOWNLOAD FILE
# ==========================================

@app.get(
    "/api/device/files/{job_id}",
    dependencies=[Depends(require_device)],
)
def download_file(job_id: str):

    with database() as connection:

        row = connection.execute(
            """
            SELECT filename, data, sha256
            FROM jobs
            WHERE id = ?
            AND status IN ('claimed', 'published')
            """,
            (job_id,),
        ).fetchone()

        if not row:
            raise HTTPException(
                status_code=404,
                detail="File not found",
            )

        update_device_status(connection)

    return Response(
        content=row["data"],
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{row["filename"]}"'
            ),
            "X-File-SHA256": row["sha256"],
            "Cache-Control": "no-store",
        },
    )


# ==========================================
# ARDUINO - CONFIRM FILE DELIVERY
# ==========================================

class FileConfirmation(BaseModel):

    sha256: str


@app.post(
    "/api/device/ack/{job_id}",
    dependencies=[Depends(require_device)],
)
def acknowledge_file(
    job_id: str,
    confirmation: FileConfirmation,
):

    with database() as connection:

        row = connection.execute(
            """
            SELECT sha256, status
            FROM jobs
            WHERE id = ?
            """,
            (job_id,),
        ).fetchone()

        if not row:
            raise HTTPException(
                status_code=404,
                detail="File not found",
            )

        if confirmation.sha256.lower() != row["sha256"]:
            raise HTTPException(
                status_code=409,
                detail="File checksum mismatch",
            )

        if row["status"] not in (
            "claimed",
            "published",
        ):
            raise HTTPException(
                status_code=409,
                detail="File has not been claimed",
            )

        connection.execute(
            """
            UPDATE jobs
            SET status = 'published',
                published_at = ?
            WHERE id = ?
            AND status = 'claimed'
            """,
            (
                int(time.time()),
                job_id,
            ),
        )

        update_device_status(connection)

    return {
        "success": True,
        "id": job_id,
        "status": "published",
    }


# ==========================================
# RUN SERVER
# ==========================================

if __name__ == "__main__":

    print("")
    print("====================================")
    print("    MulliarConnector PoC v0.1")
    print("    A.R Systems")
    print("====================================")
    print(f"Device: {DEVICE_ID}")
    print(f"Port: {PORT}")
    print(f"Database: {DATABASE_PATH}")
    print("")
    print(f"API: http://localhost:{PORT}")
    print(f"Docs: http://localhost:{PORT}/docs")
    print("====================================")
    print("")

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
    )
