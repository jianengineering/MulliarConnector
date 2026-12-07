import os
import time
import uuid
import hmac
import re
import hashlib
import logging

import uvicorn

from google.cloud import firestore
from google.cloud import storage
from google.api_core.exceptions import NotFound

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
# MULLIARCONNECTOR
# A.R Systems
# Version 0.3 - Google Firestore
# ==========================================

HOST = "0.0.0.0"
PORT = int(os.getenv("PORT", "8080"))

DEVICE_ID = os.getenv("DEVICE_ID", "SAW-01")

OPERATOR_KEY = os.environ["OPERATOR_KEY"]
DEVICE_KEY = os.environ["DEVICE_KEY"]

GCS_BUCKET = os.environ["GCS_BUCKET"]

FIRESTORE_DATABASE = os.getenv(
    "FIRESTORE_DATABASE", "(default)"
)

POLL_SECONDS = 5
HEARTBEAT_INTERVAL = 15
OFFLINE_TIMEOUT = 30

MAX_FILE_SIZE = 2 * 1024 * 1024

logger = logging.getLogger("mulliar")


# ==========================================
# GOOGLE CLOUD
# ==========================================

db = firestore.Client(
    database=FIRESTORE_DATABASE
)

storage_client = storage.Client()

bucket = storage_client.bucket(GCS_BUCKET)

jobs = db.collection("mulliar_jobs")

devices = db.collection("mulliar_devices")

device_ref = devices.document(DEVICE_ID)

JOB_FIELDS = (
    "id",
    "filename",
    "size",
    "sha256",
    "status",
    "created_at",
    "published_at",
)


# ==========================================
# FASTAPI
# ==========================================

app = FastAPI(
    title="MulliarConnector Cloud",
    description="A.R Systems machine connectivity",
    version="0.3.0",
)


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
            401,
            "Invalid operator key",
        )


def require_device(
    key: str = Depends(device_header),
):
    if not key or not hmac.compare_digest(
        key.encode(),
        DEVICE_KEY.encode(),
    ):
        raise HTTPException(
            401,
            "Invalid device key",
        )


# ==========================================
# HELPERS
# ==========================================

def now():
    return int(time.time())


def public_job(data):
    return {
        field: data.get(field)
        for field in JOB_FIELDS
    }


def get_job_ref(job_id):
    if not re.fullmatch(r"[a-f0-9]{32}", job_id):
        raise HTTPException(404, "File not found")

    return jobs.document(job_id)


def object_name(job_id):
    return f"jobs/{job_id}"


def remove_object(name):
    try:
        bucket.blob(name).delete()
    except NotFound:
        pass
    except Exception:
        logger.exception(
            "Storage cleanup failed: %s",
            name,
        )


def update_device_status():
    device_ref.set(
        {
            "id": DEVICE_ID,
            "last_seen": now(),
        },
        merge=True,
    )


def count_jobs(status):
    result = (
        jobs
        .where(
            filter=firestore.FieldFilter(
                "status", "==", status
            )
        )
        .count()
        .get()
    )

    return result[0][0].value


# ==========================================
# ROOT
# ==========================================

@app.get("/")
def root():
    return {
        "project": "MulliarConnector Cloud",
        "version": "0.3.0",
        "backend": "online",
        "database": "firestore",
        "storage": "google-cloud-storage",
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

    snapshot = device_ref.get()

    data = snapshot.to_dict() or {}

    last_seen = data.get("last_seen")

    online = (
        last_seen is not None
        and now() - last_seen < OFFLINE_TIMEOUT
    )

    return {
        "backend": "online",
        "device_id": DEVICE_ID,
        "device_online": online,
        "last_seen": last_seen,
        "queued": count_jobs("queued"),
        "claimed": count_jobs("claimed"),
        "published": count_jobs("published"),
        "poll_seconds": POLL_SECONDS,
    }


# ==========================================
# UPLOAD DAT FILE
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
            400,
            "Only .DAT and .DATA files are supported",
        )

    data = file.file.read(MAX_FILE_SIZE + 1)

    if not data:
        raise HTTPException(
            400, "File is empty"
        )

    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(
            413,
            "Maximum file size is 2 MiB",
        )

    job_id = uuid.uuid4().hex

    checksum = hashlib.sha256(data).hexdigest()

    created_at = now()

    name = object_name(job_id)

    blob = bucket.blob(name)

    # Store the binary file first.
    blob.upload_from_string(
        data,
        content_type="application/octet-stream",
        if_generation_match=0,
    )

    # Store metadata in Firestore.
    # queue_order exists only on queued jobs.
    job = {
        "id": job_id,
        "filename": filename,
        "size": len(data),
        "sha256": checksum,
        "status": "queued",
        "created_at": created_at,
        "published_at": None,
        "storage_path": name,
        "queue_order": time.time_ns(),
    }

    # A failed metadata write may leave an orphan
    # storage object for later reconciliation.
    jobs.document(job_id).create(job)

    return public_job(job)


# ==========================================
# LIST FILES
# ==========================================

@app.get(
    "/api/jobs",
    dependencies=[Depends(require_operator)],
)
def list_files():

    documents = (
        jobs.order_by(
            "created_at",
            direction=firestore.Query.DESCENDING,
        )
        .stream()
    )

    return [
        public_job(doc.to_dict())
        for doc in documents
    ]


# ==========================================
# GET FILE INFORMATION
# ==========================================

@app.get(
    "/api/jobs/{job_id}",
    dependencies=[Depends(require_operator)],
)
def get_file(job_id: str):

    snapshot = get_job_ref(job_id).get()

    if not snapshot.exists:
        raise HTTPException(
            404, "File not found"
        )

    return public_job(snapshot.to_dict())


# ==========================================
# CANCEL QUEUED FILE
# ==========================================

@firestore.transactional
def cancel_transaction(transaction, ref):

    snapshot = ref.get(transaction=transaction)

    if not snapshot.exists:
        raise HTTPException(
            409,
            "File does not exist",
        )

    data = snapshot.to_dict()

    if data["status"] != "queued":
        raise HTTPException(
            409,
            "File has already been claimed",
        )

    transaction.delete(ref)

    return data["storage_path"]


@app.delete(
    "/api/jobs/{job_id}",
    dependencies=[Depends(require_operator)],
)
def delete_file(job_id: str):

    ref = get_job_ref(job_id)

    name = cancel_transaction(
        db.transaction(),
        ref,
    )

    remove_object(name)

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

    update_device_status()

    return {
        "success": True,
        "device_id": DEVICE_ID,
        "server_time": now(),
    }


# ==========================================
# ATOMIC JOB CLAIM
# ==========================================

@firestore.transactional
def claim_next_job(transaction):

    timestamp = now()

    device_snapshot = device_ref.get(
        transaction=transaction
    )

    device = device_snapshot.to_dict() or {}

    active_id = device.get("active_job_id")

    job = None
    selected_ref = None
    clear_active = False

    # Resume interrupted transfers first.
    if active_id:

        active_ref = jobs.document(active_id)

        active_snapshot = active_ref.get(
            transaction=transaction
        )

        active_job = active_snapshot.to_dict() or {}

        if active_job.get("status") == "claimed":
            job = active_job
        else:
            clear_active = True

    # Find oldest queued job.
    if job is None:

        query = (
            jobs
            .order_by("queue_order")
            .limit(1)
        )

        results = list(
            query.stream(transaction=transaction)
        )

        if results:
            selected_ref = results[0].reference
            job = results[0].to_dict()

    # All reads completed.
    # Firestore transaction writes begin here.
    changes = {}

    if (
        timestamp - device.get("last_seen", 0)
        >= HEARTBEAT_INTERVAL
    ):
        changes["id"] = DEVICE_ID
        changes["last_seen"] = timestamp

    if selected_ref is not None:

        transaction.update(
            selected_ref,
            {
                "status": "claimed",
                "queue_order": firestore.DELETE_FIELD,
            },
        )

        job["status"] = "claimed"

        changes["active_job_id"] = job["id"]

    elif clear_active:

        changes["active_job_id"] = None

    if changes:

        transaction.set(
            device_ref,
            changes,
            merge=True,
        )

    return job


# ==========================================
# ARDUINO GET NEXT JOB
# ==========================================

@app.get(
    "/api/device/next",
    dependencies=[Depends(require_device)],
)
def next_file():

    job = claim_next_job(db.transaction())

    if not job:
        return {
            "device_id": DEVICE_ID,
            "job": None,
            "poll_seconds": POLL_SECONDS,
        }

    result = public_job(job)

    result["download_url"] = (
        f"/api/device/files/{result['id']}"
    )

    return {
        "device_id": DEVICE_ID,
        "job": result,
        "poll_seconds": POLL_SECONDS,
    }


# ==========================================
# ARDUINO DOWNLOAD
# ==========================================

@app.get(
    "/api/device/files/{job_id}",
    dependencies=[Depends(require_device)],
)
def download_file(job_id: str):

    snapshot = get_job_ref(job_id).get()

    job = snapshot.to_dict() or {}

    if job.get("status") not in (
        "claimed",
        "published",
    ):
        raise HTTPException(
            404, "File not found"
        )

    try:

        data = bucket.blob(
            job["storage_path"]
        ).download_as_bytes()

    except NotFound:

        raise HTTPException(
            503,
            "File storage unavailable",
        )

    # Verify integrity before serving.
    checksum = hashlib.sha256(data).hexdigest()

    if (
        checksum != job["sha256"]
        or len(data) != job["size"]
    ):
        raise HTTPException(
            500,
            "Stored file integrity error",
        )

    update_device_status()

    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{job["filename"]}"'
            ),
            "X-File-SHA256": job["sha256"],
            "Cache-Control": "no-store",
        },
    )


# ==========================================
# FILE DELIVERY CONFIRMATION
# ==========================================

class FileConfirmation(BaseModel):
    sha256: str


@firestore.transactional
def acknowledge_transaction(
    transaction,
    ref,
    checksum,
):

    snapshot = ref.get(transaction=transaction)

    device_snapshot = device_ref.get(
        transaction=transaction
    )

    if not snapshot.exists:
        raise HTTPException(
            404, "File not found"
        )

    job = snapshot.to_dict()

    device = device_snapshot.to_dict() or {}

    if not hmac.compare_digest(
        checksum.lower().encode(),
        job["sha256"].encode(),
    ):
        raise HTTPException(
            409,
            "File checksum mismatch",
        )

    if job["status"] not in (
        "claimed",
        "published",
    ):
        raise HTTPException(
            409,
            "File has not been claimed",
        )

    # Repeated acknowledgments are safe.
    if job["status"] == "claimed":

        transaction.update(
            ref,
            {
                "status": "published",
                "published_at": now(),
            },
        )

    changes = {
        "id": DEVICE_ID,
        "last_seen": now(),
    }

    if device.get("active_job_id") == job["id"]:
        changes["active_job_id"] = None

    transaction.set(
        device_ref,
        changes,
        merge=True,
    )


@app.post(
    "/api/device/ack/{job_id}",
    dependencies=[Depends(require_device)],
)
def acknowledge_file(
    job_id: str,
    confirmation: FileConfirmation,
):

    acknowledge_transaction(
        db.transaction(),
        get_job_ref(job_id),
        confirmation.sha256,
    )

    return {
        "success": True,
        "id": job_id,
        "status": "published",
    }


# ==========================================
# RUN SERVER
# ==========================================

if __name__ == "__main__":

    print("=" * 40)
    print("MulliarConnector v0.3")
    print("A.R Systems")
    print("Google Cloud Run + Firestore")
    print(f"Device: {DEVICE_ID}")
    print(f"Port: {PORT}")
    print("=" * 40)

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
    )
