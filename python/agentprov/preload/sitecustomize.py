"""Auto-install AgentProvenance Python T2 handoff hooks when configured via env.

Prepend the directory returned by `python3 -m agentprov.preload --print-path`
onto `PYTHONPATH` with `AGENTPROV_T2_HANDOFF_PATH` set to automatically trace
`ThreadPoolExecutor` and `asyncio.run_in_executor` handoffs without editing
executor call sites. Any downstream `sitecustomize.py` on `sys.path` is chained
automatically.
"""
import importlib.util
import os
from pathlib import Path
import sys

if os.environ.get("AGENTPROV_T2_HANDOFF_PATH"):
    try:
        from agentprov.t2_handoff import install_t2_hooks

        install_t2_hooks(os.environ["AGENTPROV_T2_HANDOFF_PATH"])
    except Exception as exc:
        try:
            sys.stderr.write(f"agentprov.preload: failed to install T2 hooks: {exc}\n")
        except Exception:
            pass

# Chain-load any downstream sitecustomize.py so user/venv hooks are not shadowed.
_THIS_FILE = Path(__file__).resolve()
for _entry in list(sys.path):
    if not _entry:
        continue
    _candidate = Path(_entry) / "sitecustomize.py"
    try:
        if _candidate.is_file() and _candidate.resolve() != _THIS_FILE:
            _spec = importlib.util.spec_from_file_location("_agentprov_chained_sitecustomize", _candidate)
            if _spec is not None and _spec.loader is not None:
                _mod = importlib.util.module_from_spec(_spec)
                _spec.loader.exec_module(_mod)
            break
    except Exception:
        break
