#!/usr/bin/env python3
"""Generate and read LXMF `state.db` files with upstream's real `LXMFStore`.

The Rust port keeps upstream's SQLite state store (`LXMF/Storage.py`,
upstream `c7a902f`) in `lxmf/src/state_store.rs`. This script proves the two
read each other's files:

    generate OUT_DIR
        Writes, with upstream's `LXMFStore`:
        - OUT_DIR/python_state.db: a store filled through upstream's API,
        - OUT_DIR/legacy/*: legacy msgpack cache files with valid and
          invalid entries,
        - OUT_DIR/python_state.json: `dump` of python_state.db, plus the
          return values and resulting rows of upstream's legacy imports of
          OUT_DIR/legacy/* (run on copies; the files are left in place).

    dump DB OUT_JSON
        Opens DB with upstream's `LXMFStore` and writes its schema, pragmas,
        rows and API answers as JSON. The Rust interop test runs this on a
        `state.db` written by the Rust store when LXMF_SRC is set.

Usage (with upstream checkouts at the reviewed commits; LXMF_SRC may also be
an extracted copy of upstream's `LXMF` package directory's parent):

    LXMF_SRC=../LXMF RNS_SRC=../Reticulum \\
        python3 tests/generate_state_db.py generate tests/fixtures/state_db
"""

import json
import os
import shutil
import sqlite3
import sys
import tempfile

for var in ("RNS_SRC", "LXMF_SRC"):
    path = os.environ.get(var)
    if not path:
        sys.exit(f"{var} must point at an upstream checkout")
    sys.path.insert(0, os.path.abspath(path))

import RNS  # noqa: E402
import RNS.vendor.umsgpack as msgpack  # noqa: E402
from LXMF.Storage import LXMFStore  # noqa: E402
from LXMF.LXMessage import LXMessage  # noqa: E402

# Quiet RNS.log, which prints to stdout.
RNS.loglevel = RNS.LOG_CRITICAL

FUTURE = 4_000_000_000.0
PAST = 1_000_000_000.0

# Destinations and IDs the dump asks the API about.
DESTINATIONS = [bytes([b]) * 16 for b in (0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23, 0x24)]
TRANSIENT_IDS = [bytes([b]) * 32 for b in (0x01, 0x02, 0x03, 0x04, 0x05)]

TABLES = {
    "stamp_costs": "destination_hash",
    "delivered_transient_ids": "transient_id",
    "processed_transient_ids": "transient_id",
    "tickets_outbound": "destination_hash",
    "tickets_inbound": "ticket",
    "ticket_deliveries": "destination_hash",
}


def value(v):
    """A SQLite or API value as tagged JSON, floats as exact repr."""
    if v is None:
        return None
    if isinstance(v, bool):
        return {"bool": v}
    if isinstance(v, bytes):
        return {"blob": v.hex()}
    if isinstance(v, int):
        return {"int": v}
    if isinstance(v, float):
        return {"real": repr(v)}
    if isinstance(v, (list, tuple)):
        return [value(x) for x in v]
    raise TypeError(type(v))


def raw_dump(db_path):
    conn = sqlite3.connect(db_path)
    out = {
        "schema": [
            list(row)
            for row in conn.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name"
            )
        ],
        "pragmas": {
            name: conn.execute(f"PRAGMA {name}").fetchone()[0]
            for name in ("user_version", "auto_vacuum", "journal_mode", "page_size")
        },
        "tables": {},
    }
    for table, key in TABLES.items():
        rows = []
        for row in conn.execute(f"SELECT * FROM {table} ORDER BY {key}"):
            row = list(row)
            if table == "stamp_costs":
                # `used` is a read time: only whether it is set compares.
                row[2] = "set" if row[2] is not None else None
                rows.append([value(row[0]), value(row[1]), row[2], value(row[3])])
            else:
                rows.append([value(x) for x in row])
        out["tables"][table] = rows
    conn.close()
    return out


def api_dump(db_path):
    store = LXMFStore(db_path)
    out = {"destinations": {}, "transient_ids": {}}
    for destination in DESTINATIONS:
        tickets = store.get_inbound_tickets(destination)
        out["destinations"][destination.hex()] = {
            "outbound_ticket": value(store.get_outbound_ticket(destination)),
            "outbound_ticket_expiry": value(store.get_outbound_ticket_expiry(destination)),
            "inbound_tickets": None if tickets is None else sorted(t.hex() for t in tickets),
            "reusable_inbound_ticket": value(
                store.get_reusable_inbound_ticket(destination, LXMessage.TICKET_RENEW)
            ),
            "last_ticket_delivery": value(store.get_last_ticket_delivery(destination)),
            "stamp_cost": value(store.get_outbound_stamp_cost(destination)),
        }
    for transient_id in TRANSIENT_IDS:
        out["transient_ids"][transient_id.hex()] = {
            "has_delivered": store.has_delivered(transient_id),
        }
    out["known_delivered"] = sorted(t.hex() for t in store.known_delivered(TRANSIENT_IDS))
    # Claims on a copy of what is there: existing IDs are duplicates.
    out["claim_delivered"] = {
        t.hex(): store.conditionally_claim_delivered(t, 1_700_000_100.0) for t in TRANSIENT_IDS
    }
    out["claim_processed"] = {
        t.hex(): store.conditionally_claim_processed(t, 1_700_000_100.0) for t in TRANSIENT_IDS
    }
    store.close()
    return out


def dump(db_path):
    """Raw rows from one copy and API answers from another, so the API's
    writes (`used`, claims) do not show in the rows."""
    with tempfile.TemporaryDirectory() as tmp:
        raw_copy = os.path.join(tmp, "raw.db")
        api_copy = os.path.join(tmp, "api.db")
        shutil.copyfile(db_path, raw_copy)
        shutil.copyfile(db_path, api_copy)
        return {"raw": raw_dump(raw_copy), "api": api_dump(api_copy)}


def fill(store):
    """The store contents the Rust interop test writes too."""
    store.conditionally_claim_delivered(bytes([0x01]) * 32, 1_700_000_000.5)
    store.mark_locally_delivered(bytes([0x02]) * 32, 1_700_000_001.25)
    store.mark_locally_delivered(bytes([0x02]) * 32, 1_700_000_001.75)
    store.conditionally_claim_processed(bytes([0x03]) * 32, 1_700_000_002.0)
    store.unconditionally_mark_processed(bytes([0x04]) * 32, 1_700_000_003.0)
    store.update_stamp_cost(bytes([0x10]) * 16, 12.5)
    store.update_stamp_cost(bytes([0x11]) * 16, None)
    store.update_stamp_cost(bytes([0x12]) * 16, 8)
    store.get_outbound_stamp_cost(bytes([0x10]) * 16)
    store.remember_ticket(bytes([0x20]) * 16, [FUTURE, bytes([0xA0]) * 16])
    store.remember_ticket(bytes([0x21]) * 16, [PAST, bytes([0xA1]) * 16])
    store.store_inbound_ticket(bytes([0x22]) * 16, bytes([0xB0]) * 16, FUTURE)
    store.store_inbound_ticket(bytes([0x22]) * 16, bytes([0xB1]) * 16, FUTURE - 100_000_000.0)
    store.store_inbound_ticket(bytes([0x23]) * 16, bytes([0xB2]) * 16, PAST)
    store.mark_last_ticket_delivery(bytes([0x22]) * 16, 1_700_000_004.0)


def legacy_files():
    """Legacy caches with entries upstream's import keeps and skips."""
    good_id = bytes([0x31]) * 32
    files = {}
    files["local_deliveries"] = msgpack.packb({
        good_id: 1_700_000_010.5,
        bytes([0x32]) * 32: 1_700_000_011,  # int timestamp
        bytes([0x33]) * 31: 1_700_000_012.0,  # short ID
        bytes([0x34]) * 32: 0,  # not after the epoch
        bytes([0x35]) * 32: -5.0,
        bytes([0x36]) * 32: True,  # bool is not a timestamp
        bytes([0x37]) * 32: "1700000013",
        "a string key": 1_700_000_014.0,
        bytes([0x01]) * 32: 1_000.0,  # already in the store: ignored
    })
    files["locally_processed"] = msgpack.packb({
        bytes([0x41]) * 32: 1_700_000_020.0,
        bytes([0x42]) * 32: None,
    })
    files["outbound_stamp_costs"] = msgpack.packb({
        bytes([0x51]) * 16: [1_700_000_030.0, 9.75],
        bytes([0x52]) * 16: [1_700_000_031, 7],  # int cost
        bytes([0x53]) * 16: [1_700_000_032.0, None],
        bytes([0x54]) * 16: [1_700_000_033.0, "8"],  # str cost
        bytes([0x55]) * 16: [1_700_000_034.0],  # short entry
        bytes([0x56]) * 15: [1_700_000_035.0, 3.0],  # short hash
        bytes([0x57]) * 16: [None, 3.0],
        bytes([0x58]) * 16: [1_700_000_036.0, 4.0, "extra"],
        bytes([0x10]) * 16: [1_700_000_037.0, 99.0],  # already in the store
    })
    files["available_tickets"] = msgpack.packb({
        "outbound": {
            bytes([0x61]) * 16: [FUTURE, bytes([0xC1]) * 16],
            bytes([0x62]) * 16: [FUTURE, bytes([0xC2]) * 15],  # short ticket
            bytes([0x63]) * 16: [FUTURE],
            bytes([0x64]) * 16: ["soon", bytes([0xC4]) * 16],
        },
        "inbound": {
            bytes([0x65]) * 16: {
                bytes([0xD1]) * 16: [FUTURE],
                bytes([0xD2]) * 16: [FUTURE, "extra"],
                bytes([0xD3]) * 16: [],
                bytes([0xD4]) * 17: [FUTURE],
                bytes([0xD5]) * 16: FUTURE,  # not a list
            },
            bytes([0x66]) * 16: [bytes([0xD6]) * 16],  # not a dict
        },
        "last_deliveries": {
            bytes([0x67]) * 16: 1_700_000_040.0,
            bytes([0x68]) * 16: "yesterday",
        },
    })
    # Not a dict; and not msgpack at all.
    files["not_a_dict"] = msgpack.packb([1, 2, 3])
    files["garbage"] = b"\xc1\xc1\xc1"
    # Trailing bytes after the dict are ignored by umsgpack.
    files["trailing"] = msgpack.packb({bytes([0x71]) * 32: 1_700_000_050.0}) + b"\x00\x01"
    # A cost Python's sqlite3 cannot bind fails the whole import.
    files["huge_cost"] = msgpack.packb({
        bytes([0x72]) * 16: [1_700_000_060.0, 2**63],
        bytes([0x73]) * 16: [1_700_000_061.0, 5.0],
    })
    return files


IMPORTS = [
    ("local_deliveries", "import_legacy_delivered"),
    ("locally_processed", "import_legacy_processed"),
    ("outbound_stamp_costs", "import_legacy_stamp_costs"),
    ("available_tickets", "import_legacy_tickets"),
    ("not_a_dict", "import_legacy_delivered"),
    ("garbage", "import_legacy_delivered"),
    ("trailing", "import_legacy_processed"),
    ("huge_cost", "import_legacy_stamp_costs"),
]


def generate(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    db_path = os.path.join(out_dir, "python_state.db")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db_path + suffix):
            os.remove(db_path + suffix)
    store = LXMFStore(db_path)
    fill(store)
    store.close()

    legacy_dir = os.path.join(out_dir, "legacy")
    os.makedirs(legacy_dir, exist_ok=True)
    for name, data in legacy_files().items():
        with open(os.path.join(legacy_dir, name), "wb") as legacy_file:
            legacy_file.write(data)

    # Import each legacy file into a copy of the store, in order.
    imports = []
    with tempfile.TemporaryDirectory() as tmp:
        import_db = os.path.join(tmp, "state.db")
        shutil.copyfile(db_path, import_db)
        store = LXMFStore(import_db)
        for name, method in IMPORTS:
            path = os.path.join(tmp, name)
            shutil.copyfile(os.path.join(legacy_dir, name), path)
            imported = getattr(store, method)(path)
            imports.append({
                "file": name,
                "method": method,
                "imported": imported,
                "renamed": os.path.exists(path + ".imported") and not os.path.exists(path),
            })
        store.close()
        after_imports = raw_dump(import_db)

    expected = dump(db_path)
    expected["imports"] = imports
    expected["after_imports"] = after_imports["tables"]
    with open(os.path.join(out_dir, "python_state.json"), "w") as out:
        json.dump(expected, out, indent=1, sort_keys=True)
        out.write("\n")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "generate":
        generate(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "dump":
        with open(sys.argv[3], "w") as out:
            json.dump(dump(sys.argv[2]), out, indent=1, sort_keys=True)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
