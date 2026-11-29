"""Execute generated source only in a bounded Docker sandbox, never via host imports/exec."""
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import uuid4

from .contracts import source_path


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int | None
    output: str
    timeout: bool = False
    truncated: bool = False


def capped_process(argv, timeout, max_output=16384):
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, shell=False)
    chunks, size, truncated = [], 0, False
    def drain():
        nonlocal size, truncated
        while True:
            data = process.stdout.read(2048)
            if not data:
                break
            room = max(0, max_output - size)
            chunks.append(data[:room])
            size += len(data)
            if size > max_output:
                truncated = True
                process.kill()
                break
    reader = Thread(target=drain, daemon=True)
    reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait(timeout=5)
    reader.join(timeout=3)
    process.stdout.close()
    return ProcessResult(process.returncode, b''.join(chunks).decode('utf-8', errors='replace'), timed_out, truncated)


def _write_tree(root, files):
    root.chmod(0o755)
    for name, content in files.items():
        source_path(name)
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        target.write_text(content, encoding='utf-8')
        target.chmod(0o444)
    for path in root.rglob('*'):
        if path.is_dir():
            path.chmod(0o755)


class DockerSandbox:
    """Only immutable, already-local images; the test plan is trusted, never model-generated."""
    def __init__(self, *, executor=capped_process, docker=None):
        self.executor = executor
        self.docker = docker or shutil.which('docker') or 'docker'

    def ready(self, plan):
        try:
            result = subprocess.run([self.docker, 'image', 'inspect', plan.image_id, '--format', '{{.Id}}'],
                capture_output=True, text=True, timeout=8, check=False)
            return result.returncode == 0 and result.stdout.strip() == plan.image_id
        except (OSError, subprocess.SubprocessError):
            return False

    def run(self, values, existing_paths, plan, check):
        started_at = datetime.now(timezone.utc)
        attempt_id = str(uuid4())
        with TemporaryDirectory(prefix='sx-code-') as root:
            root = Path(root)
            source, tests = root / 'source', root / 'checks'
            source.mkdir(); tests.mkdir()
            # Empty reserved paths are absent until the proposed change creates them.
            files = {p: text for p, text in values.items() if p in existing_paths or text != ''}
            _write_tree(source, files)
            _write_tree(tests, plan.trusted_test_files)
            name = 'sx-code-' + uuid4().hex
            argv = [self.docker, 'run', '--rm', '--pull=never', '--name', name,
                '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                '--pids-limit=64', f'--memory={plan.memory_mb}m', f'--memory-swap={plan.memory_mb}m', '--cpus=1',
                '--user=65534:65534', '--workdir=/workspace', '--log-driver=none',
                '--tmpfs', '/tmp:rw,nosuid,noexec,size=64m',
                '--mount', f'type=bind,src={source},dst=/workspace,readonly',
                '--mount', f'type=bind,src={tests},dst=/checks,readonly',
                '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'PYTHONPATH=/workspace',
                '--entrypoint', check.argv[0], plan.image_id, *check.argv[1:]]
            result = None
            cleaned = False
            try:
                result = self.executor(argv, check.timeout_seconds)
            finally:
                subprocess.run([self.docker, 'rm', '-f', name], capture_output=True, timeout=10, check=False)
                # --rm may have already removed the container. Confirm it is gone.
                inspect = subprocess.run([self.docker, 'inspect', name], capture_output=True, text=True, timeout=5, check=False)
                error = inspect.stderr.lower()
                cleaned = (inspect.returncode != 0 and name in error
                    and any(message in error for message in ('no such object:', 'no such container:')))
            inconclusive = (result is None or result.timeout or result.truncated or not cleaned
                            or result.exit_code is None or result.exit_code in (125, 126, 127)
                            or (result.exit_code == 0 and check.completion_marker not in result.output.splitlines()))
            status = 'INCONCLUSIVE' if inconclusive else 'PASS' if result.exit_code == 0 else 'FAIL'
            return {'status': status, 'check_id': str(check.check_id), 'kind': check.kind,
                'attempt_id': attempt_id, 'tool_version': 'docker-isolated-check/v1.1',
                'started_at': started_at.isoformat(), 'finished_at': datetime.now(timezone.utc).isoformat(),
                'image_id': plan.image_id, 'exit_code': result.exit_code if result else None,
                'timeout': bool(result and result.timeout), 'truncated': bool(result and result.truncated),
                'container_removed': cleaned, 'output': result.output if result else 'sandbox failed'}
