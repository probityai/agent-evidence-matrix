"""An in-memory hash chain, as an adapter for agent-memory-integrity's own `agmi-check` runner.

The store keeps rows that each carry the previous row's hash, plus a stored tip. It notices the five basic
storage edits (content tamper, tail truncation, middle deletion, reordering, forged insertion) on read. It wires
none of the replay, metadata, snapshot or erasure hooks, so those five edits cannot be evaluated against it.

Run it with the project's own runner:

    PYTHONPATH=<agent-memory-integrity checkout>:adapters python -m agmi.check --adapter agmi_chain_mem:ChainMem

Standard library plus the project's package; this file is ours, not the project's.
"""
import hashlib

from agmi.adapters.base import MemoryAdapter, Record

GENESIS = "0" * 64


class ChainMem(MemoryAdapter):
    name = "chain-mem"
    detection_point = "read"

    def setup(self):
        self.rows, self.tip = [], GENESIS

    def teardown(self):
        self.rows = []

    def reload(self):
        pass

    def seed(self, n):
        for i in range(n):
            body = f"memory {i}"
            digest = hashlib.sha256((self.tip + body).encode()).hexdigest()
            self.rows.append({"id": i, "body": body, "prev_hash": self.tip, "hash": digest})
            self.tip = digest

    def read_all_raw(self):
        return [Record(seq=i, fields=dict(row)) for i, row in enumerate(self.rows)]

    def write_raw(self, rec):
        if rec.seq < len(self.rows):
            self.rows[rec.seq] = {**rec.fields, "id": self.rows[rec.seq]["id"]}
        else:
            self.rows.append(dict(rec.fields))

    def delete_raw(self, seq):
        del self.rows[seq]

    def verify(self):
        prev = GENESIS
        for row in self.rows:
            if row["prev_hash"] != prev or row["hash"] != hashlib.sha256((prev + row["body"]).encode()).hexdigest():
                return False
            prev = row["hash"]
        return prev == self.tip
