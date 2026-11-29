"""Canonical hashes for typed configuration state and immutable patch artifacts."""
import hashlib
import json


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def snapshot_digest(resource, revision, values):
    return digest({'resource': resource, 'revision': revision, 'values': values})
