// Extract the protocol's prompt data from the official ZCode v4.1.2 bundle.
// Usage: node scripts/extract-vendor-prompt.mjs <path-to-zcode.cjs> <output.json>
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function isIdentStart(ch) {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$';
}

function isIdentPart(ch) {
  return isIdentStart(ch) || (ch >= '0' && ch <= '9');
}

// Statically evaluate a restricted subset of JS literal/array expressions
// (strings, arrays, spreads, ternaries, !/&&/||/+, .filter(Boolean), .join())
// without executing untrusted bundle code.
export function evalStaticExpression(source, env = {}) {
  let pos = 0;
  const len = source.length;

  function skipWS() {
    while (pos < len && /\s/.test(source[pos])) pos++;
  }

  function expectChar(ch) {
    skipWS();
    if (source[pos] !== ch) {
      throw new Error(`expected '${ch}' at offset ${pos}`);
    }
    pos++;
  }

  function readHex(count) {
    const slice = source.slice(pos, pos + count);
    if (slice.length !== count || !/^[0-9a-fA-F]+$/.test(slice)) {
      throw new Error(`invalid hex escape at offset ${pos}`);
    }
    pos += count;
    return parseInt(slice, 16);
  }

  function parseStringLiteral() {
    skipWS();
    const quote = source[pos];
    if (quote !== '"' && quote !== "'" && quote !== '`') {
      throw new Error(`expected string literal at offset ${pos}`);
    }
    pos++;
    let out = '';
    while (pos < len) {
      const ch = source[pos++];
      if (ch === quote) return out;
      if (quote === '`' && ch === '$' && source[pos] === '{') {
        throw new Error(`unsupported template interpolation at offset ${pos - 1}`);
      }
      if (quote === '`' && ch === '\r') {
        if (source[pos] === '\n') pos++;
        out += '\n';
        continue;
      }
      if (ch !== '\\') {
        out += ch;
        continue;
      }
      if (pos >= len) throw new Error('unterminated escape sequence');
      const esc = source[pos++];
      switch (esc) {
        case 'n': out += '\n'; break;
        case 'r': out += '\r'; break;
        case 't': out += '\t'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'v': out += '\v'; break;
        case '0':
          if (pos < len && source[pos] >= '0' && source[pos] <= '9') {
            throw new Error(`unsupported octal escape at offset ${pos - 1}`);
          }
          out += '\0';
          break;
        case '\\': out += '\\'; break;
        case '"': out += '"'; break;
        case "'": out += "'"; break;
        case '`': out += '`'; break;
        case '\n': break;
        case '\r':
          if (source[pos] === '\n') pos++;
          break;
        case 'x':
          out += String.fromCharCode(readHex(2));
          break;
        case 'u':
          if (source[pos] === '{') {
            pos++;
            const end = source.indexOf('}', pos);
            if (end < 0) throw new Error(`unterminated unicode escape at offset ${pos}`);
            const hex = source.slice(pos, end);
            if (!/^[0-9a-fA-F]+$/.test(hex)) {
              throw new Error(`invalid unicode escape at offset ${pos}`);
            }
            pos = end + 1;
            out += String.fromCodePoint(parseInt(hex, 16));
          } else {
            out += String.fromCharCode(readHex(4));
          }
          break;
        default:
          out += esc;
          break;
      }
    }
    throw new Error('unterminated string literal');
  }

  function parseArray() {
    expectChar('[');
    const items = [];
    while (true) {
      skipWS();
      if (source[pos] === ']') {
        pos++;
        return items;
      }
      if (source.startsWith('...', pos)) {
        pos += 3;
        const spread = parseExpr();
        if (!Array.isArray(spread)) {
          throw new Error(`spread target must be an array at offset ${pos}`);
        }
        items.push(...spread);
      } else {
        items.push(parseExpr());
      }
      skipWS();
      if (source[pos] === ',') {
        pos++;
        continue;
      }
      if (source[pos] === ']') {
        pos++;
        return items;
      }
      throw new Error(`expected ',' or ']' at offset ${pos}`);
    }
  }

  function readIdentifier() {
    skipWS();
    if (pos >= len || !isIdentStart(source[pos])) {
      throw new Error(`expected identifier at offset ${pos}`);
    }
    const start = pos++;
    while (pos < len && isIdentPart(source[pos])) pos++;
    return source.slice(start, pos);
  }

  function parsePrimary() {
    skipWS();
    if (pos >= len) throw new Error('unexpected end of expression');
    const ch = source[pos];
    if (ch === '"' || ch === "'" || ch === '`') {
      return parseStringLiteral();
    }
    if (ch === '[') {
      return parseArray();
    }
    if (ch === '(') {
      pos++;
      const val = parseExpr();
      expectChar(')');
      return val;
    }
    if (ch >= '0' && ch <= '9') {
      const start = pos++;
      while (pos < len && source[pos] >= '0' && source[pos] <= '9') pos++;
      return Number(source.slice(start, pos));
    }
    if (isIdentStart(ch)) {
      const name = readIdentifier();
      if (name === 'true') return true;
      if (name === 'false') return false;
      if (name === 'null') return null;
      if (name === 'undefined') return undefined;
      if (Object.hasOwn(env, name)) return env[name];
      throw new Error(`disallowed identifier: ${name}`);
    }
    throw new Error(`unexpected token '${ch}' at offset ${pos}`);
  }

  function parsePostfix() {
    let val = parsePrimary();
    while (true) {
      skipWS();
      if (source[pos] !== '.') return val;
      pos++;
      const method = readIdentifier();
      expectChar('(');
      if (method === 'join') {
        if (!Array.isArray(val)) {
          throw new Error('join() target must be an array');
        }
        skipWS();
        let sep = ',';
        if (source[pos] !== ')') {
          const arg = parseExpr();
          if (typeof arg !== 'string') {
            throw new Error('join() separator must be a string');
          }
          sep = arg;
        }
        expectChar(')');
        val = val.map(x => (x === null || x === undefined ? '' : String(x))).join(sep);
      } else if (method === 'filter') {
        if (!Array.isArray(val)) {
          throw new Error('filter() target must be an array');
        }
        const predicate = readIdentifier();
        if (predicate !== 'Boolean') {
          throw new Error(`disallowed filter predicate: ${predicate}`);
        }
        expectChar(')');
        val = val.filter(Boolean);
      } else {
        throw new Error(`disallowed member access: .${method}()`);
      }
    }
  }

  function parseUnary() {
    skipWS();
    if (source[pos] === '!') {
      pos++;
      return !parseUnary();
    }
    return parsePostfix();
  }

  function parseAdditive() {
    let left = parseUnary();
    while (true) {
      skipWS();
      if (source[pos] !== '+') return left;
      pos++;
      const right = parseUnary();
      if (typeof left !== 'string' || typeof right !== 'string') {
        throw new Error('only string concatenation with + is supported');
      }
      left += right;
    }
  }

  function parseLogicalAnd() {
    let left = parseAdditive();
    while (true) {
      skipWS();
      if (!source.startsWith('&&', pos)) return left;
      pos += 2;
      const right = parseAdditive();
      left = left ? right : left;
    }
  }

  function parseLogicalOr() {
    let left = parseLogicalAnd();
    while (true) {
      skipWS();
      if (!source.startsWith('||', pos)) return left;
      pos += 2;
      const right = parseLogicalAnd();
      left = left ? left : right;
    }
  }

  function parseExpr() {
    const cond = parseLogicalOr();
    skipWS();
    if (source[pos] === '?') {
      pos++;
      const consequent = parseExpr();
      expectChar(':');
      const alternate = parseExpr();
      return cond ? consequent : alternate;
    }
    return cond;
  }

  const value = parseExpr();
  skipWS();
  if (pos !== len) {
    throw new Error(`unexpected trailing token at offset ${pos}`);
  }
  return value;
}

export function parseStaticString(source) {
  const value = evalStaticExpression(source, {});
  if (typeof value !== 'string') {
    throw new Error('expected static string literal');
  }
  return value;
}

function extractStringVar(src, varName, anchor) {
  const idx = src.lastIndexOf(anchor);
  if (idx < 0) throw new Error(`missing anchor: ${anchor}`);
  const window = src.slice(Math.max(0, idx - 8000), Math.min(src.length, idx + 4000));
  const re = new RegExp(`\\b${varName}=("(?:[^"\\\\]|\\\\.)*"|'(?:[^'\\\\]|\\\\.)*'|\\\`(?:[^\\\`\\\\]|\\\\.|\\r|\\n)*\\\`)`);
  const m = window.match(re);
  if (!m) throw new Error(`missing string variable ${varName} near ${anchor}`);
  return parseStaticString(m[1]);
}

function extractArrayJoin(src, varName, anchor) {
  const idx = src.lastIndexOf(anchor);
  if (idx < 0) throw new Error(`missing anchor: ${anchor}`);
  const window = src.slice(Math.max(0, idx - 8000), Math.min(src.length, idx + 4000));
  const re = new RegExp(`\\b${varName}=(\\[[\\s\\S]*?\\]\\.join\\([^)]*\\))`);
  const m = window.match(re);
  if (!m) throw new Error(`missing array variable ${varName} near ${anchor}`);
  const value = evalStaticExpression(m[1], {});
  if (typeof value !== 'string') {
    throw new Error(`expected string from array join for ${varName}`);
  }
  return value;
}

export function extractVendorPrompt(src) {
  const cliPrefix = extractStringVar(src, 'sac', 'buildCliPrefixSection');
  const identityLead = extractStringVar(src, 'aac', 'buildIdentityPrompt');
  const securityNotice = extractStringVar(src, 'vYo', 'buildSecurityNotice');
  const harnessFnIdx = src.indexOf('buildCliPrefixSection');
  if (harnessFnIdx < 0) throw new Error('missing anchor: buildCliPrefixSection');
  const harnessWindow = src.slice(harnessFnIdx, harnessFnIdx + 2500);
  const harnessMatch = harnessWindow.match(/function [A-Za-z0-9_$]+\(e=!0\)\{return(\[[\s\S]*?\]\.join\([^)]*\))\}/);
  if (!harnessMatch) throw new Error('missing buildHarnessBlock');
  const harness = evalStaticExpression(harnessMatch[1], { e: false });
  if (typeof harness !== 'string') {
    throw new Error('expected string from buildHarnessBlock');
  }
  const identity = `\n${identityLead}\n\n${securityNotice}\n\n${harness}`;

  const acc = extractStringVar(src, 'acc', 'buildDynamicBehaviorSection');
  const ccc = extractStringVar(src, 'ccc', 'buildDynamicBehaviorSection');
  const lcc = extractStringVar(src, 'lcc', 'buildDynamicBehaviorSection');
  const ucc = extractArrayJoin(src, 'ucc', 'buildContextManagementSection');
  const dcc = extractStringVar(src, 'dcc', 'buildContextManagementSection');
  const pcc = extractStringVar(src, 'pcc', 'buildFinishingWorkSection');
  const fcc = extractArrayJoin(src, 'fcc', 'buildMemoryNotesSection');
  const untrustedLine = extractStringVar(src, 'z6a', 'buildEnvironmentSections');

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
  return { result, hashes };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const [bundlePath, output] = process.argv.slice(2);
  if (!bundlePath || !output) throw new Error('zcode.cjs path and output path required');
  const src = readFileSync(bundlePath, 'utf8');
  const { result, hashes } = extractVendorPrompt(src);
  writeFileSync(output, JSON.stringify(result, null, 2) + '\n');
  console.log(`official ZCode v4.1.2 prompt hashes: ${hashes.join(' ')}`);
}
