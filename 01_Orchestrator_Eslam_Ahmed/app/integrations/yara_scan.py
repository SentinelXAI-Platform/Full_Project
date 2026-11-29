import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("sentinelx.yara")

DEFAULT_RULES = """
rule EICAR_Test_File
{
    strings:
        $eicar = "X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_Eval_In_Web_Response
{
    strings:
        $a = "eval(" ascii
        $b = "base64_decode(" ascii
    condition:
        $a or $b
}
"""


def yara_available() -> bool:
    try:
        import yara  # noqa: F401
        return True
    except Exception:
        return False


def scan_bytes(data: bytes, rules_path: Optional[str] = None) -> Dict[str, Any]:
    if not yara_available():
        return {"available": False, "matches": [], "reason": "yara-python is not installed"}
    try:
        import yara
        if rules_path:
            rules = yara.compile(filepath=rules_path)
        else:
            rules = yara.compile(source=DEFAULT_RULES)
        matches = [m.rule for m in rules.match(data=data)]
        return {"available": True, "matches": matches}
    except Exception as exc:
        logger.warning("YARA scan failed: %s", exc)
        return {"available": False, "matches": [], "reason": str(exc)}


def scan_path(path: str, rules_path: Optional[str] = None) -> Dict[str, Any]:
    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        return {"available": yara_available(), "matches": [], "reason": f"file not found: {path}"}
    return scan_bytes(file_path.read_bytes(), rules_path=rules_path)
