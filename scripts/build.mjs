#!/usr/bin/env node
// Builds the checker from src/: dist/checker.html (the page: one self-contained file that opens straight from the folder),
// dist/pactograph-check.mjs (the command-line tool, Node 20+) and dist/pactograph-checker.mjs (the library, ESM).
//   node scripts/build.mjs                 builds dist/
//   CHECKER_COMMIT=<sha> node scripts/build.mjs   records the commit the build came from (shown on the page)
import { build } from 'esbuild';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const commit = /^[0-9a-f]{7,40}$/.test(process.env.CHECKER_COMMIT ?? '') ? process.env.CHECKER_COMMIT : '';
const define = { __CHECKER_COMMIT__: JSON.stringify(commit) };
mkdirSync(`${root}dist`, { recursive: true });

// keep src/certs.ts in step with certs/*.pem: every published seal certificate and log key (production and preview)
const pem = (f) => readFileSync(`${root}certs/${f}`, 'utf8').trim();
const published = (prefix) => readdirSync(`${root}certs`).filter((f) => f.startsWith(prefix) && f.endsWith('.pem')).sort();
const certs = [
  "// Public keys and certificates the checker trusts (the same files are in certs/, from their owners' own sites).",
  '// Generated from certs/*.pem by scripts/build.mjs; a test checks they match.',
  '',
  "/** Pactograph's published document-seal certificates (PEM): pactograph.com's (production) and the preview's. */",
  `export const PACTOGRAPH_SEAL_CERTS: string[] = [${published('pactograph-seal-').map((f) => JSON.stringify(pem(f))).join(', ')}];`,
  '',
  "/** Pactograph's published Sigstore log keys (PEM): pactograph.com's (production) and the preview's. */",
  `export const PACTOGRAPH_LOG_KEYS: string[] = [${published('pactograph-log-key-').map((f) => JSON.stringify(pem(f))).join(', ')}];`,
  '',
].join('\n');
writeFileSync(`${root}src/certs.ts`, certs);

const lib = await build({ entryPoints: [`${root}src/index.ts`], bundle: true, format: 'esm', platform: 'neutral', target: 'es2022', define, write: false, legalComments: 'none' });
writeFileSync(`${root}dist/pactograph-checker.mjs`, `// pactograph-checker ${readFileSync(`${root}VERSION`, 'utf8').trim()} (Apache-2.0): https://github.com/adoistic/pactograph-checker\n${lib.outputFiles[0].text}`);

const cli = await build({ entryPoints: [`${root}cli/main.ts`], bundle: true, format: 'esm', platform: 'node', target: 'node20', define, write: false, banner: { js: '#!/usr/bin/env node' }, legalComments: 'none' });
writeFileSync(`${root}dist/pactograph-check.mjs`, cli.outputFiles[0].text, { mode: 0o755 });

const web = await build({ entryPoints: [`${root}web/entry.ts`], bundle: true, minify: true, format: 'iife', platform: 'browser', target: 'es2020', define, write: false, legalComments: 'none' });
const js = web.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
const version = readFileSync(`${root}VERSION`, 'utf8').trim();
const source = commit ? `https://github.com/adoistic/pactograph-checker/commit/${commit}` : `https://github.com/adoistic/pactograph-checker/releases/tag/v${version}`;
const html = readFileSync(`${root}web/template.html`, 'utf8')
  .replace('/*SCRIPT*/', js)
  .replaceAll('{{VERSION}}', version)
  .replaceAll('{{SOURCE}}', source)
  .replaceAll('{{COMMIT}}', commit ? ` · commit ${commit.slice(0, 12)}` : '');
writeFileSync(`${root}dist/checker.html`, html);
console.log(`built dist/: checker.html ${(html.length / 1024).toFixed(0)} KB, pactograph-check.mjs, pactograph-checker.mjs (v${version}${commit ? `, ${commit.slice(0, 12)}` : ''})`);
