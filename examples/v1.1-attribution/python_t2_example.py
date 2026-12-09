#!/usr/bin/env python3
"""Example: Python ThreadPoolExecutor + asyncio T2 handoff receipt emission."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile

from agentprov.t2_handoff import install_t2_hooks, tool_call_scope, uninstall_t2_hooks


async def run_example(sink_path: str, preload_mode: bool) -> None:
    if not preload_mode:
        install_t2_hooks(sink_path)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            shared = Path(tmp) / "shared.txt"
            shared.write_text("v1.1 T2 attribution sample\n", encoding="utf-8")
            loop = asyncio.get_running_loop()
            with ThreadPoolExecutor(max_workers=2) as pool:
                async def call_read(call_id: str) -> str:
                    with tool_call_scope(
                        call_id,
                        run_id="run-demo",
                        session_id="sess-py",
                        operation="open_read",
                        target=str(shared),
                    ):
                        return await loop.run_in_executor(pool, shared.read_text, "utf-8")

                # Two concurrent calls reading the exact same path on distinct worker TIDs.
                await asyncio.gather(call_read("call-py-1"), call_read("call-py-2"))
    finally:
        if not preload_mode:
            uninstall_t2_hooks()


def main() -> None:
    preload_mode = "--preload-mode" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--preload-mode"]
    sink = args[0] if args else "/tmp/py-t2.jsonl"
    asyncio.run(run_example(sink, preload_mode))
    if not preload_mode:
        print(f"wrote Python T2 handoff receipts to {sink}")


if __name__ == "__main__":
    main()
