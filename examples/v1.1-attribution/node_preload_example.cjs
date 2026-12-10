'use strict';
/**
 * Example handler for `agentprov telemetry node-worker --preload`.
 *
 * Notice there are ZERO AgentProvenance marker imports or calls here:
 * when dispatched with `--preload`, AgentProvenance automatically wraps
 * `fs.open` / `fs.promises.open` with AsyncLocalStorage token bracketing,
 * and the Linux ARM64 eBPF uprobe records both read-only (`openat`) and
 * write-intent (`openat_write`) opens with exact O_WRONLY/O_CREAT/O_TRUNC flags.
 */
const fs = require('node:fs');

module.exports = async function handleRequest({ request, file }) {
  const fh = await fs.promises.open(file, 'w');
  try {
    await fh.writeFile(`written by ${request}\n`, 'utf8');
  } finally {
    await fh.close();
  }
};
