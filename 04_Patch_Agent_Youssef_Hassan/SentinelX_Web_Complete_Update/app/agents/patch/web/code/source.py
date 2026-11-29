"""Read-only, explicitly scoped source collection; never run code from the host repository."""
from pathlib import Path
from datetime import datetime, timezone
from .contracts import source_path


def read_source(root, existing_paths, new_file_slots=(), *, max_bytes=131072):
    root = Path(root).resolve(strict=True)
    values, total = {}, 0
    for name in (*existing_paths, *new_file_slots):
        source_path(name)
        path = root
        for part in name.split('/'):
            path = path / part
            if path.is_symlink():
                raise PermissionError('symlink source paths are not accepted')
        if not path.resolve().is_relative_to(root):
            raise PermissionError('source path escaped project')
        if name in new_file_slots:
            if path.exists():
                raise ValueError('reserved new-file path already exists')
            text = ''
        else:
            if not path.is_file() or path.stat().st_size > max_bytes:
                raise ValueError('missing or oversized selected source file')
            text = path.read_text(encoding='utf-8')
        total += len(text.encode())
        if total > max_bytes or '\x00' in text:
            raise ValueError('binary or oversized repository context')
        values[name] = text
    return values


class LocalCodeGuard:
    """Trusted local-operator input only; production supplies an authoritative service resolver."""
    def __init__(self, request, root=None):
        self.request, self.root, self.revoked = request, root, False

    def check(self, request):
        if self.revoked or request != self.request or request.web.patch.binding.environment_kind != 'TWIN':
            raise PermissionError('local source task not authorized')
        if datetime.now(timezone.utc) >= request.web.patch.authorization_expires_at:
            raise PermissionError('local source task authorization expired')
        if self.root is not None:
            values = read_source(self.root, request.policy.existing_paths, request.policy.new_file_slots,
                                 max_bytes=request.policy.max_total_bytes)
            if values != request.web.patch.snapshot.values:
                raise PermissionError('repository changed after the accepted snapshot')
