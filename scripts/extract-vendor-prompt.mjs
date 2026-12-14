// Extract the protocol's prompt data from the official ZCode v4.1.2 bundle.
// Usage: node scripts/extract-vendor-prompt.mjs <path-to-zcode.cjs> <output.json>
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import vm from 'node:vm';

const [bundlePath, output] = process.argv.slice(2);
if (!bundlePath || !output) throw new Error('zcode.cjs path and output path required');
const src = readFileSync(bundlePath, 'utf8');

function extractStringVar(varName, anchor) {
  const idx = src.lastIndexOf(anchor);
  if (idx < 0) throw new Error(`missing anchor: ${anchor}`);
  const window = src.slice(Math.max(0, idx - 8000), Math.min(src.length, idx + 4000));
  const re = new RegExp(`\\b${varName}=("(?:[^"\\\\]|\\\\.)*"|'(?:[^'\\\\]|\\\\.)*'|\\\`(?:[^\\\`\\\\]|\\\\.|\\r|\\n)*\\\`)`);
  const m = window.match(re);
  if (!m) throw new Error(`missing string variable ${varName} near ${anchor}`);
  return vm.runInNewContext(`"use strict"; (${m[1]})`, {});
}

function extractArrayJoin(varName, anchor) {
  const idx = src.lastIndexOf(anchor);
  if (idx < 0) throw new Error(`missing anchor: ${anchor}`);
  const window = src.slice(Math.max(0, idx - 8000), Math.min(src.length, idx + 4000));
  const re = new RegExp(`\\b${varName}=(\\[[\\s\\S]*?\\]\\.join\\([^)]*\\))`);
  const m = window.match(re);
  if (!m) throw new Error(`missing array variable ${varName} near ${anchor}`);
  return vm.runInNewContext(`"use strict"; (${m[1]})`, {});
}

const cliPrefix = extractStringVar('sac', 'buildCliPrefixSection');
const identityLead = extractStringVar('aac', 'buildIdentityPrompt');
const securityNotice = extractStringVar('vYo', 'buildSecurityNotice');
const harnessFnIdx = src.indexOf('buildCliPrefixSection');
if (harnessFnIdx < 0) throw new Error('missing anchor: buildCliPrefixSection');
const harnessWindow = src.slice(harnessFnIdx, harnessFnIdx + 2500);
const harnessMatch = harnessWindow.match(/function [A-Za-z0-9_$]+\(e=!0\)\{return(\[[\s\S]*?\]\.join\([^)]*\))\}/);
if (!harnessMatch) throw new Error('missing buildHarnessBlock');
const harness = vm.runInNewContext(`"use strict"; ((e) => (${harnessMatch[1]}))(false)`, {});
const identity = `\n${identityLead}\n\n${securityNotice}\n\n${harness}`;

const acc = extractStringVar('acc', 'buildDynamicBehaviorSection');
const ccc = extractStringVar('ccc', 'buildDynamicBehaviorSection');
const lcc = extractStringVar('lcc', 'buildDynamicBehaviorSection');
const ucc = extractArrayJoin('ucc', 'buildContextManagementSection');
const dcc = extractStringVar('dcc', 'buildContextManagementSection');
const pcc = extractStringVar('pcc', 'buildFinishingWorkSection');
const fcc = extractArrayJoin('fcc', 'buildMemoryNotesSection');
const untrustedLine = extractStringVar('z6a', 'buildEnvironmentSections');

const result = {
  cliPrefix,
  identity,
  dynamicSections: [
    [acc, ccc, lcc].join('\n\n'),
    [ucc, dcc].join('\n\n'),
    pcc,
    fcc,
  ],
  environment: {
    heading: '# Environment',
    invokedLine: 'You have been invoked in the following environment: ',
    platformLabel: 'Platform',
    osVersionLabel: 'OS Version',
    untrustedLine,
    poweredByLine: 'You are powered by the model named {provider}/{model}.',
    currentDateLine: "Today's date is {date}.",
  },
};

const expected = [
  '7779642ea44a4696',
  '00cdd3396071ffbf',
  '7d843753f3adae93',
  '406a0480d88086cd',
  '1e5fddd219170280',
  '6725e50b481e213a',
  '2eb4e85cb1768f1b',
];
const hashes = [
  result.cliPrefix,
  result.identity,
  ...result.dynamicSections,
  result.environment.untrustedLine,
].map(x => createHash('sha256').update(x).digest('hex').slice(0, 16));

if (JSON.stringify(hashes) !== JSON.stringify(expected)) {
  throw new Error(`vendor prompt hashes do not match: ${hashes.join(' ')}`);
}
writeFileSync(output, JSON.stringify(result, null, 2) + '\n');
console.log(`official ZCode v4.1.2 prompt hashes: ${hashes.join(' ')}`);
