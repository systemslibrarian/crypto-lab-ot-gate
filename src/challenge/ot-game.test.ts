import { describe, expect, it } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { buildMessageView, createOtChallenge, sampleFairBit } from './ot-game';
import fixtures from '../../python/fixtures/vectors.json';

const Point = ed25519.Point;
const toHex = (value: Uint8Array): string => Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('');

describe('OT Gate Challenge contract', () => {
  it('reproduces the shared browser and native-Python fixtures', () => {
    for (const fixture of fixtures) {
      const view = buildMessageView(
        fixture.mode as 'honest' | 'malicious-sender',
        fixture.bit as 0 | 1,
        BigInt(fixture.sender_scalar),
        BigInt(fixture.receiver_scalar),
      );
      expect({ mode: view.mode, A: toHex(view.A), B: toHex(view.B) }, fixture.name).toEqual(fixture.view);
    }
  });

  it('validates construction modes and hidden choice bits', () => {
    expect(() => buildMessageView('unknown' as 'honest', 0, 7n, 11n)).toThrow(/Unknown OT Challenge mode/);
    expect(() => buildMessageView('honest', 2 as 0, 7n, 11n)).toThrow(/hidden choice/);
  });

  it('samples both fair-bit outcomes from the low random bit', () => {
    expect(sampleFairBit((target) => { target[0] = 2; return target; })).toBe(0);
    expect(sampleFairBit((target) => { target[0] = 3; return target; })).toBe(1);
  });

  it('honest sender messages are torsion-free for both hidden choices', () => {
    for (const bit of [0, 1] as const) {
      const view = buildMessageView('honest', bit, 7n, 11n);
      expect(Point.fromBytes(view.A).isTorsionFree()).toBe(true);
      expect(Point.fromBytes(view.B).isTorsionFree()).toBe(true);
    }
  });

  it('malicious sender mode carries a choice-dependent torsion component', () => {
    const zero = buildMessageView('malicious-sender', 0, 7n, 11n);
    const one = buildMessageView('malicious-sender', 1, 7n, 11n);
    expect(Point.fromBytes(zero.A).isSmallOrder()).toBe(true);
    expect(Point.fromBytes(zero.B).isTorsionFree()).toBe(true);
    expect(Point.fromBytes(one.B).isTorsionFree()).toBe(false);
  });

  it('returns copied public encodings and keeps the hidden bit private', async () => {
    const game = createOtChallenge('honest', {
      randomBit: () => 1,
      sampleSenderScalar: () => 7n,
      sampleReceiverScalar: () => 11n,
    });
    const view = await game.oracles.message(null) as unknown as { mode: string; A: Uint8Array; B: Uint8Array };
    expect(view.mode).toBe('honest');
    expect(view.A).toHaveLength(32);
    expect(view.B).toHaveLength(32);
    expect(Object.keys(view).sort()).toEqual(['A', 'B', 'mode']);
  });

  it('validates the query budget and result type fail-closed', async () => {
    const malformed = createOtChallenge('honest');
    await expect(malformed.oracles.message(0)).rejects.toThrow(/message\(None\)/);
    await expect(malformed.oracles.message(null)).rejects.toThrow(/message\(None\)/);
    const repeated = createOtChallenge('honest');
    await repeated.oracles.message(null);
    await expect(repeated.oracles.message(null)).rejects.toThrow(/one message/);
    for (const answer of [true, false, -1, 2, '0', null]) {
      expect(() => createOtChallenge('honest').parseResult(answer)).toThrow(/integer 0 or 1/);
    }
  });

  it('checker and rendered title agree for correct and incorrect answers', async () => {
    const correct = await createOtChallenge('honest', { randomBit: () => 1 }).finish(1);
    expect(correct).toMatchObject({ won: true, title: 'Correct receiver choice' });
    const wrong = await createOtChallenge('honest', { randomBit: () => 0 }).finish(1);
    expect(wrong).toMatchObject({ won: false, title: 'Incorrect receiver choice' });
  });
});
