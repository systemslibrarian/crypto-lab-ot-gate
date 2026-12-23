import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { PYTHON_STARTER, TORSION_SOLUTION, otExercises } from '../student-challenge';

const kit = resolve('python');
const read = (path: string): string => readFileSync(resolve(kit, path), 'utf8');

// The kit needs only Python 3.11 or newer. Where python3 is missing, the last
// test is reported as skipped.
const python = spawnSync('python3', ['-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'], { encoding: 'utf8' });
const pythonReady = !python.error && python.status === 0;

describe('take-home Python kit', () => {
  it('ships the same starter and worked solution as the page', () => {
    expect(read('starters/adversary.py')).toBe(PYTHON_STARTER);
    expect(read('solutions/torsion_test.py')).toBe(TORSION_SOLUTION);
    for (const exercise of otExercises) {
      expect(exercise.python?.starter).toBe(PYTHON_STARTER);
      expect(exercise.worked?.pythonSource).toBe(TORSION_SOLUTION);
    }
  });

  it('ships the helpers that the page loads', () => {
    expect(read('labkit/helpers.py')).toBe(readFileSync(resolve('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'), 'utf8'));
  });

  it('offers the same exercises with the same time limit', () => {
    expect(read('labkit/game.py')).toContain('MODES = ("honest", "malicious-sender")\n');
    expect(otExercises.map((exercise) => exercise.id)).toEqual(['honest', 'malicious-sender']);
    expect(read('run_game.py')).toContain('TIME_LIMIT = 4.0 ');
  });

  it.skipIf(!pythonReady)('passes its own tests (python -m unittest)', () => {
    const run = spawnSync('python3', ['-m', 'unittest', 'discover', '-s', 'tests'], {
      cwd: kit, encoding: 'utf8', timeout: 120_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    });
    const summary = run.stderr.trim().split('\n').slice(-3).join(' | ');
    console.log(`python kit: ${summary}`);
    expect(run.status, run.stderr.slice(-3000)).toBe(0);
  }, 150_000);
});
