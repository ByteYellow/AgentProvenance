'use strict';
// Zero-source-edit Node.js preload for AgentProvenance T2 libuv L3 attribution.
// Load via NODE_OPTIONS="--require /path/to/preload.cjs" with AGENTPROV_UV_MARKER
// set, or call install(mark, asyncLocalStorage) from a managed runner.
// Only brackets libuv fs submissions when an active dispatch token is present
// in AsyncLocalStorage; unmarked calls remain unmarked (fail-closed).
const fs = require('node:fs');
const path = require('node:path');
const mod = require('node:module');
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
  const state = { mark, store, wrapped: [], activeToken: 0, usedTokens: new Set(), warnedReuse: false };
  const bracket = (fn, thisArg, args) => {
    const token = store.getStore();
    if (!Number.isInteger(token) || token <= 0 || token >= 0xffffffff) {
      return fn.apply(thisArg, args);
    }
    const prev = state.activeToken;
    if (prev === token) {
      return fn.apply(thisArg, args);
    }
    if (state.usedTokens.has(token)) {
      if (!state.warnedReuse) {
        state.warnedReuse = true;
        process.stderr.write('agentprov preload: single-use token already consumed; leaving extra fs call unmarked\n');
      }
      return fn.apply(thisArg, args);
    }
    state.usedTokens.add(token);
    mark(token);
    state.activeToken = token;
    try {
      return fn.apply(thisArg, args);
    } finally {
      mark(prev);
      state.activeToken = prev;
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
  if (typeof mod.syncBuiltinESMExports === 'function') {
    try {
      mod.syncBuiltinESMExports();
    } catch (_) {
      // Ignore on older Node runtimes where syncBuiltinESMExports is unavailable.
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
  const markerPath = process.env.AGENTPROV_UV_MARKER;
  if (path.isAbsolute(markerPath)) {
    try {
      const mark = require(markerPath);
      install(mark, defaultStore);
    } catch (err) {
      if (process.env.AGENTPROV_STRICT_PRELOAD === '1') {
        throw err;
      }
      process.stderr.write(`agentprov preload warning: failed to load marker ${markerPath}: ${err.message}\n`);
    }
  } else {
    process.stderr.write('agentprov preload warning: ignoring non-absolute AGENTPROV_UV_MARKER\n');
  }
}

module.exports = { install, store: defaultStore };
