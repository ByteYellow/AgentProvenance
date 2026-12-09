'use strict';
// Zero-source-edit Node.js preload for AgentProvenance T2 libuv L3 attribution.
// Load via NODE_OPTIONS="--require /path/to/preload.cjs" with AGENTPROV_UV_MARKER
// set, or call install(mark, asyncLocalStorage) from a managed runner.
// Only brackets libuv fs submissions when an active dispatch token is present
// in AsyncLocalStorage; unmarked calls remain unmarked (fail-closed).
const fs = require('node:fs');
const { AsyncLocalStorage } = require('node:async_hooks');

const CALLBACK_METHODS = ['open', 'readFile', 'writeFile', 'appendFile'];
const PROMISE_METHODS = ['open', 'readFile', 'writeFile', 'appendFile'];

function install(mark, store) {
  if (typeof mark !== 'function' || !store || typeof store.getStore !== 'function') {
    throw new TypeError('mark function and AsyncLocalStorage store required');
  }
  if (globalThis.__agentprovUVPreloadInstalled) {
    return globalThis.__agentprovUVPreloadState;
  }
  const state = { mark, store, wrapped: [] };
  const bracket = (fn, thisArg, args) => {
    const token = store.getStore();
    if (!Number.isInteger(token) || token <= 0 || token >= 0xffffffff) {
      return fn.apply(thisArg, args);
    }
    mark(token);
    try {
      return fn.apply(thisArg, args);
    } finally {
      mark(0);
    }
  };
  for (const name of CALLBACK_METHODS) {
    const orig = fs[name];
    if (typeof orig !== 'function') continue;
    fs[name] = function agentprovWrappedFS(...args) {
      return bracket(orig, this, args);
    };
    state.wrapped.push('fs.' + name);
  }
  if (fs.promises) {
    for (const name of PROMISE_METHODS) {
      const orig = fs.promises[name];
      if (typeof orig !== 'function') continue;
      fs.promises[name] = function agentprovWrappedFSPromises(...args) {
        return bracket(orig, this, args);
      };
      state.wrapped.push('fs.promises.' + name);
    }
  }
  globalThis.__agentprovUVPreloadInstalled = true;
  globalThis.__agentprovUVPreloadState = state;
  return state;
}

const defaultStore = globalThis.__agentprovUVContext || new AsyncLocalStorage();
globalThis.__agentprovUVContext = defaultStore;
globalThis.__agentprovUVPreload = { install, store: defaultStore };

if (process.env.AGENTPROV_UV_MARKER) {
  const mark = require(process.env.AGENTPROV_UV_MARKER);
  install(mark, defaultStore);
}

module.exports = { install, store: defaultStore };
