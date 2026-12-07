import os
from pathlib import Path

import main

# Cloud configuration
main.OPERATOR_KEY = os.environ["OPERATOR_KEY"]
main.DEVICE_KEY = os.environ["DEVICE_KEY"]

main.DEVICE_ID = os.getenv(
    "DEVICE_ID", "SAW-01"
)

main.DATABASE_PATH = Path(
    os.getenv(
        "DATABASE_PATH",
        "/var/data/mulliar.sqlite3"
    )
)

main.DATABASE_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

# Initialize persistent database
main.initialize_database()

app = main.app
