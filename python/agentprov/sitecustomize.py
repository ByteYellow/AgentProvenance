"""Auto-install AgentProvenance Python T2 handoff hooks when configured via env.

Place `python/agentprov` on `PYTHONPATH` with `AGENTPROV_T2_HANDOFF_PATH` set to
automatically trace ThreadPoolExecutor & asyncio.run_in_executor handoffs with
zero changes to application code.
"""
import os

if os.environ.get("AGENTPROV_T2_HANDOFF_PATH"):
    try:
        from t2_handoff import install_t2_hooks
    except ImportError:
        from agentprov.t2_handoff import install_t2_hooks
    install_t2_hooks(os.environ["AGENTPROV_T2_HANDOFF_PATH"])
