import sys
import types
import importlib.util
from pathlib import Path

# Ensure app.agents.patch package is loaded
patch_path = Path(__file__).resolve().parents[2]
web_path = patch_path / "SentinelX_Web_Complete_Update" / "app" / "agents" / "patch" / "web"

if "app" not in sys.modules:
    sys.modules["app"] = types.ModuleType("app")
if "app.agents" not in sys.modules:
    sys.modules["app.agents"] = types.ModuleType("app.agents")

spec = importlib.util.spec_from_file_location(
    "app.agents.patch",
    patch_path / "__init__.py",
    submodule_search_locations=[str(patch_path)],
)
patch_mod = importlib.util.module_from_spec(spec)
sys.modules["app.agents.patch"] = patch_mod
spec.loader.exec_module(patch_mod)

if web_path.exists():
    web_spec = importlib.util.spec_from_file_location(
        "app.agents.patch.web",
        web_path / "__init__.py",
        submodule_search_locations=[str(web_path)],
    )
    web_mod = importlib.util.module_from_spec(web_spec)
    sys.modules["app.agents.patch.web"] = web_mod
    patch_mod.web = web_mod
    web_spec.loader.exec_module(web_mod)
