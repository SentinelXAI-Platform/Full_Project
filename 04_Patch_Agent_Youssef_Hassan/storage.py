"""Private immutable local artifacts for CLI/lab runs; production injects a DB store."""
import json
import os
from pathlib import Path
from uuid import UUID, uuid4


class LocalArtifactStore:
    def __init__(self, root, *, workspace_id: UUID):
        self.workspace_id = workspace_id
        self.root = Path(root).resolve() / str(workspace_id)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def put(self, *, workspace_id, environment_id, kind, payload):
        if workspace_id != self.workspace_id:
            raise PermissionError('workspace mismatch')
        ref = uuid4()
        record = {'id': str(ref), 'workspace_id': str(workspace_id),
                  'environment_id': str(environment_id), 'kind': kind, 'payload': payload}
        # Exclusive creation and mode prevent overwrite or world-readable artifacts.
        path = self.root / f'{ref}.json'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(record, stream, sort_keys=True, indent=2)
        return ref

    def get(self, ref: UUID):
        ref = UUID(str(ref))
        record = json.loads((self.root / f'{ref}.json').read_text())
        if record['workspace_id'] != str(self.workspace_id) or record['id'] != str(ref):
            raise PermissionError('artifact binding mismatch')
        return record
