'use strict';

/**
 * Test preload: make `require('better-sqlite3')` fail so the server must use
 * its node:sqlite fallback. Loaded with `node --require`.
 */
const Module = require('node:module');

const original = Module._load;
Module._load = function patched(request, parent, isMain) {
  if (request === 'better-sqlite3') {
    const err = new Error("Cannot find module 'better-sqlite3' (blocked by QA fixture)");
    err.code = 'MODULE_NOT_FOUND';
    throw err;
  }
  return original.apply(this, arguments);
};