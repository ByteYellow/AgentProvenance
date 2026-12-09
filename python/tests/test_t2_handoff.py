import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest

from agentprov.t2_handoff import (
    SCHEMA,
    install_t2_hooks,
    record_inline_effect,
    tool_call_scope,
    uninstall_t2_hooks,
)


class TestPythonT2Handoff(unittest.TestCase):
    def tearDown(self):
        uninstall_t2_hooks()

    def test_concurrent_same_file_executor_disambiguation_and_unmarked_abstention(self):
        with tempfile.TemporaryDirectory() as tmp:
            sink = Path(tmp) / "handoff.jsonl"
            target = Path(tmp) / "shared.txt"
            target.write_text("seed", encoding="utf-8")
            install_t2_hooks(str(sink))

            barrier = threading.Barrier(2)

            def read_shared(label: str) -> tuple[str, int]:
                barrier.wait(timeout=5)
                data = target.read_text(encoding="utf-8")
                return data, threading.get_native_id()

            async def run_concurrent():
                loop = asyncio.get_running_loop()
                with ThreadPoolExecutor(max_workers=2) as pool:
                    # Unmarked call outside tool_call_scope must emit NO receipt.
                    await loop.run_in_executor(pool, lambda: target.read_text(encoding="utf-8"))

                    async def invoke(call_id: str):
                        with tool_call_scope(
                            call_id,
                            run_id="run-py-t2",
                            session_id="sess-py-1",
                            operation="open_read",
                            target=str(target),
                        ):
                            return await loop.run_in_executor(pool, read_shared, call_id)

                    return await asyncio.gather(invoke("call-A"), invoke("call-B"))

            results = asyncio.run(run_concurrent())
            self.assertEqual(len(results), 2)

            rows = [json.loads(line) for line in sink.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(rows), 2, f"expected exactly 2 receipts (unmarked omitted), got {rows}")
            by_call = {r["call_id"]: r for r in rows}
            self.assertEqual(set(by_call.keys()), {"call-A", "call-B"})
            self.assertNotEqual(by_call["call-A"]["generation"], by_call["call-B"]["generation"])
            self.assertNotEqual(by_call["call-A"]["worker_tid"], by_call["call-B"]["worker_tid"])
            for cid, r in by_call.items():
                self.assertEqual(r["schema"], SCHEMA)
                self.assertEqual(r["runtime"], "python")
                self.assertEqual(r["mode"], "thread_pool_executor")
                self.assertEqual(r["pid"], os.getpid())
                self.assertEqual(r["target"], str(target))
                self.assertGreater(r["worker_enter_ns"], 0)
                self.assertGreaterEqual(r["worker_exit_ns"], r["worker_enter_ns"])
                self.assertGreaterEqual(r["worker_enter_ns"], r["submit_ns"])

    def test_inline_event_loop_effect_and_unmarked_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            sink = Path(tmp) / "inline.jsonl"
            target = Path(tmp) / "inline.txt"
            # Unmarked inline call emits nothing.
            record_inline_effect("open_write", str(target), lambda: target.write_text("u", encoding="utf-8"))
            self.assertFalse(sink.exists())

            with tool_call_scope("call-inline", run_id="run-py", session_id="s1", sink_path=str(sink)):
                record_inline_effect("open_write", str(target), lambda: target.write_text("m", encoding="utf-8"))

            rows = [json.loads(line) for line in sink.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["mode"], "asyncio_inline")
            self.assertEqual(rows[0]["call_id"], "call-inline")
            self.assertEqual(rows[0]["operation"], "open_write")


if __name__ == "__main__":
    unittest.main()
