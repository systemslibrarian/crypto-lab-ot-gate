#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const sourcePath = join(root, 'src/challenge/ot-game.ts');
const original = readFileSync(sourcePath, 'utf8');
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const sourceDigest = digest(original);

const mutations = [
  {
    id: 'accept-unknown-mode',
    from: "  if (mode !== 'honest' && mode !== 'malicious-sender') throw new TypeError('Unknown OT Challenge mode.');",
    to: "  if (mode !== 'honest' && mode !== 'malicious-sender' && false) throw new TypeError('Unknown OT Challenge mode.');",
    owner: 'validates construction modes and hidden choice bits',
  },
  {
    id: 'accept-non-bit-choice',
    from: "  if (bit !== 0 && bit !== 1) throw new TypeError('The hidden choice must be 0 or 1.');",
    to: "  if (bit !== 0 && bit !== 1 && false) throw new TypeError('The hidden choice must be 0 or 1.');",
    owner: 'validates construction modes and hidden choice bits',
  },
  {
    id: 'reverse-sender-world',
    from: "  const A = mode === 'honest' ? G.multiply(senderScalar) : TORSION;",
    to: "  const A = mode !== 'honest' ? G.multiply(senderScalar) : TORSION;",
    owner: 'honest sender messages are torsion-free for both hidden choices',
  },
  {
    id: 'reverse-hidden-choice-point',
    from: '  const B = bit === 0 ? rG : A.add(rG);',
    to: '  const B = bit === 0 ? A.add(rG) : rG;',
    owner: 'reproduces the shared browser and native-Python fixtures',
  },
  {
    id: 'collapse-fair-bit',
    from: '  return (target[0]! & 1) as 0 | 1;',
    to: '  return (target[0]! & 0) as 0 | 1;',
    owner: 'samples both fair-bit outcomes from the low random bit',
  },
  {
    id: 'accept-non-bit-result',
    from: '  if (raw === 0 || raw === 1) return raw;',
    to: '  if (raw === 0 || raw === 1 || raw === 2) return raw as 0 | 1;',
    owner: 'validates the query budget and result type fail-closed',
  },
  {
    id: 'accept-oracle-argument',
    from: "        if (argument !== null) return fail(new TypeError('Call message(None).'));",
    to: "        if (argument !== null && false) return fail(new TypeError('Call message(None).'));",
    owner: 'validates the query budget and result type fail-closed',
  },
  {
    id: 'remove-query-budget',
    from: "        if (queried) return fail(new Error('This game allows one message(None) call.'));",
    to: "        if (queried && false) return fail(new Error('This game allows one message(None) call.'));",
    owner: 'validates the query budget and result type fail-closed',
  },
  {
    id: 'remove-sticky-failure',
    from: '    if (failure) throw failure;',
    to: '    if (failure && false) throw failure;',
    owner: 'validates the query budget and result type fail-closed',
  },
  {
    id: 'invert-win-condition',
    from: '        won: guess === bit,',
    to: '        won: guess !== bit,',
    owner: 'checker and rendered title agree for correct and incorrect answers',
  },
  {
    id: 'invert-verdict-title',
    from: "        title: guess === bit ? 'Correct receiver choice' : 'Incorrect receiver choice',",
    to: "        title: guess !== bit ? 'Correct receiver choice' : 'Incorrect receiver choice',",
    owner: 'checker and rendered title agree for correct and incorrect answers',
  },
  {
    id: 'fixed-default-bit',
    from: '  const bit = (options.randomBit ?? sampleFairBit)();',
    to: '  const bit = (options.randomBit ?? (() => 0 as const))();',
    owner: 'draws a fresh fair bit and fresh scalars in every default game',
  },
  {
    id: 'zero-default-randomness',
    from: '  fill: (target: Uint8Array<ArrayBuffer>) => void = (target) => { crypto.getRandomValues(target); },',
    to: '  fill: (target: Uint8Array<ArrayBuffer>) => void = (target) => { target.fill(0); },',
    owner: 'draws a fresh fair bit and fresh scalars in every default game',
  },
  {
    id: 'fixed-sender-scalar',
    from: '  const senderScalar = (options.sampleSenderScalar ?? (() => randomScalar(true)))();',
    to: '  const senderScalar = (options.sampleSenderScalar ?? (() => 7n))();',
    owner: 'draws a fresh fair bit and fresh scalars in every default game',
  },
  {
    id: 'fixed-receiver-scalar',
    from: '  const receiverScalar = (options.sampleReceiverScalar ?? (() => randomScalar(false)))();',
    to: '  const receiverScalar = (options.sampleReceiverScalar ?? (() => 11n))();',
    owner: 'draws a fresh fair bit and fresh scalars in every default game',
  },
  {
    id: 'identity-instead-of-torsion',
    from: 'const TORSION = Point.fromHex(ED25519_TORSION_SUBGROUP[3]!);',
    to: 'const TORSION = Point.fromHex(ED25519_TORSION_SUBGROUP[0]!);',
    owner: 'malicious sender mode carries a choice-dependent torsion component',
  },
  {
    id: 'leak-hidden-bit-in-view',
    from: '        return structuredClone(view) as unknown as WireValue;',
    to: '        return structuredClone({ ...view, bit }) as unknown as WireValue;',
    owner: 'returns copied public encodings and keeps the hidden bit private',
  },
  {
    id: 'finished-game-stays-open',
    from: '      const guess = readGuess(answer);\n      closed = true;',
    to: '      const guess = readGuess(answer);\n      void closed;',
    owner: 'uses the same refusal and result words as the Python kit',
  },
  {
    id: 'dispose-keeps-game-open',
    from: '    dispose: () => {\n      closed = true;',
    to: '    dispose: () => {\n      void closed;',
    owner: 'uses the same refusal and result words as the Python kit',
  },
  {
    id: 'detail-names-the-guess-twice',
    from: '        detail: `Your guess was ${guess}; the receiver choice was ${bit}.`,',
    to: '        detail: `Your guess was ${guess}; the receiver choice was ${guess}.`,',
    owner: 'uses the same refusal and result words as the Python kit',
  },
  {
    id: 'drop-transcript',
    from: '        queries: transcript.map((entry) => ({ ...entry })),',
    to: '        queries: [],',
    owner: 'uses the same refusal and result words as the Python kit',
  },
  {
    id: 'swap-distinguishing-record',
    from: '        distinguishing: { bit, guess },',
    to: '        distinguishing: { bit: guess, guess: bit },',
    owner: 'records the hidden bit and the guess in their own fields',
  },
];

function run(command, args) {
  const result = spawnSync(command, args, { cwd: root, encoding: 'utf8', stdio: 'pipe' });
  return {
    command: [command, ...args].join(' '),
    status: result.status,
    output: `${result.stdout ?? ''}${result.stderr ?? ''}`,
  };
}

function buildRecord() {
  const result = run('npm', ['run', 'build']);
  if (result.status !== 0) throw new Error(result.output || 'build failed');
  const entries = readdirSync(join(root, 'dist/assets')).filter((name) => /^index-.*\.js$/.test(name));
  if (entries.length !== 1) throw new Error(`expected one index-<hash>.js entry, found ${entries.join(', ')}`);
  const entry = entries[0];
  return { ...result, entry, sha256: digest(readFileSync(join(root, 'dist/assets', entry))) };
}

function testRecord(owner) {
  return run(join(root, 'node_modules/.bin/vitest'), [
    'run',
    'src/challenge/ot-game.test.ts',
    '-t',
    owner,
    '--reporter=dot',
  ]);
}

function restore() {
  writeFileSync(sourcePath, original);
  if (digest(readFileSync(sourcePath)) !== sourceDigest) {
    throw new Error('Challenge source was not restored byte for byte.');
  }
}

const evidence = {
  schema: 1,
  generatedUtc: new Date().toISOString(),
  baselineCommit: run('git', ['rev-parse', 'HEAD']).output.trim(),
  source: relative(root, sourcePath),
  baseline: null,
  mutations: [],
};

try {
  evidence.baseline = buildRecord();
  const baselineTest = testRecord('OT Gate Challenge contract');
  if (baselineTest.status !== 0) throw new Error('Clean Challenge test baseline failed.');
  evidence.baseline.test = baselineTest;

  for (const mutation of mutations) {
    const occurrences = original.split(mutation.from).length - 1;
    if (occurrences !== 1) {
      throw new Error(`${mutation.id}: expected one source anchor, found ${occurrences}`);
    }
    writeFileSync(sourcePath, original.replace(mutation.from, mutation.to));
    const mutatedBuild = buildRecord();
    if (mutatedBuild.sha256 === evidence.baseline.sha256) {
      throw new Error(`${mutation.id}: production entry hash did not change`);
    }
    const test = testRecord(mutation.owner);
    if (test.status === 0) throw new Error(`${mutation.id}: owning test stayed green`);
    restore();
    const restoredBuild = buildRecord();
    if (restoredBuild.sha256 !== evidence.baseline.sha256) {
      throw new Error(`${mutation.id}: restored entry hash differs from baseline`);
    }
    const restoredTest = testRecord(mutation.owner);
    if (restoredTest.status !== 0) throw new Error(`${mutation.id}: restored owning test failed`);
    evidence.mutations.push({ ...mutation, mutatedBuild, test, restoredBuild, restoredTest });
    console.log(`caught ${evidence.mutations.length}/${mutations.length}: ${mutation.id}`);
  }

  const out = join(root, 'docs/evidence/student-challenge-mutations.json');
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(`wrote ${relative(root, out)}; all source and bundle hashes restored`);
} finally {
  restore();
}
