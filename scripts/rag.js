#!/usr/bin/env node
'use strict';

/**
 * RAG CLI — same engine the console uses, for the terminal.
 *
 *   node scripts/rag.js index             rebuild database/rag.db
 *   node scripts/rag.js query "scope"     ranked hits with path:lines
 *   node scripts/rag.js commit            draft a commit message from the index
 *   node scripts/rag.js export            write .nexus/rag-index.jsonl
 *   node scripts/rag.js import [file]     load a snapshot (default .nexus/...)
 */

const rag = require('../lib/rag');

const [command, ...rest] = process.argv.slice(2);
const arg = rest.join(' ').trim();

function main() {
  switch (command) {
    case 'index': {
      const result = rag.index();
      console.log(`indexed ${result.chunks} chunk(s) from ${result.files} file(s) -> ${result.db}`);
      console.log(`  ${Object.entries(result.byKind).map(([kind, n]) => `${kind}=${n}`).join('  ')}`);
      return 0;
    }
    case 'query': {
      if (!arg) {
        console.error('usage: node scripts/rag.js query "your question"');
        return 2;
      }
      const result = rag.query(arg, { limit: 10 });
      if (!result.count) {
        console.log('no hits — run: npm run rag:index');
        return 1;
      }
      for (const hit of result.hits) {
        const where = hit.lines ? `${hit.path}:${hit.lines}` : hit.path;
        console.log(`\n${where}`);
        console.log(`  ${hit.snippet}`);
      }
      return 0;
    }
    case 'commit': {
      const draft = rag.commitMessage();
      if (!draft.ok) {
        console.error(`${draft.error}: ${draft.detail}`);
        return 1;
      }
      console.log(draft.subject);
      console.log('');
      console.log(draft.body);
      return 0;
    }
    case 'export': {
      const result = rag.exportTo();
      console.log(`wrote ${result.chunks} chunk(s) -> ${result.path} (${(result.bytes / 1024).toFixed(0)} KB)`);
      return 0;
    }
    case 'import': {
      const result = rag.importFrom(arg || undefined);
      if (!result.ok) {
        console.error(`${result.error}: ${result.path}`);
        return 1;
      }
      console.log(`imported ${result.chunks} chunk(s) from ${result.path}`);
      return 0;
    }
    default:
      console.error('usage: node scripts/rag.js <index|query|commit|export|import>');
      return 2;
  }
}

let code = 1;
try {
  code = main();
} catch (err) {
  console.error(`error: ${err.message}`);
} finally {
  rag.close();
}
process.exit(code);