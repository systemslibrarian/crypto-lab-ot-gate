import { describe, expect, it } from 'vitest';
import { ED25519_TORSION_SUBGROUP, ed25519 } from '@noble/curves/ed25519.js';
import { buildMessageView, createOtChallenge, sampleFairBit } from './ot-game';
import { receiverChoose, senderInit } from '../ot';
import fixtures from '../../python/fixtures/vectors.json';
import messages from '../../python/fixtures/messages.json';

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

  it('uses the same refusal and result words as the Python kit', async () => {
    const malformed = createOtChallenge('honest');
    await expect(malformed.oracles.message(0)).rejects.toThrow(messages.callWithNone);
    const repeated = createOtChallenge('honest');
    await repeated.oracles.message(null);
    await expect(repeated.oracles.message(null)).rejects.toThrow(messages.oneCall);
    expect(() => createOtChallenge('honest').parseResult(2)).toThrow(messages.answer);
    const finished = createOtChallenge('honest');
    await finished.finish(0);
    await expect(finished.oracles.message(null)).rejects.toThrow(messages.closed);
    expect(() => finished.finish(0)).toThrow(messages.closed);
    const disposed = createOtChallenge('honest');
    disposed.dispose?.();
    await expect(disposed.oracles.message(null)).rejects.toThrow(messages.closed);
    const played = createOtChallenge('malicious-sender', { randomBit: () => 1 });
    await played.oracles.message(null);
    const won = await played.finish(1);
    expect(won).toMatchObject({ title: messages.won, detail: 'Your guess was 1; the receiver choice was 1.' });
    expect(won.queries).toEqual([{ method: 'message', input: 'no input', output: messages.queryOutput }]);
    const lost = await createOtChallenge('honest', { randomBit: () => 0 }).finish(1);
    expect(lost).toMatchObject({ title: messages.lost, detail: 'Your guess was 1; the receiver choice was 0.', queries: [] });
  });

  it('records the hidden bit and the guess in their own fields', async () => {
    for (const bit of [0, 1] as const) {
      for (const guess of [0, 1] as const) {
        const outcome = await createOtChallenge('malicious-sender', { randomBit: () => bit }).finish(guess);
        expect(outcome.won).toBe(guess === bit);
        expect(outcome.distinguishing).toEqual({ bit, guess });
        expect(outcome.record).toEqual({ mode: 'malicious-sender' });
      }
    }
  });

  it('builds the same points as the lab sender and receiver', () => {
    for (const bit of [0, 1] as const) {
      const sender = senderInit();
      const receiver = receiverChoose(sender.ABytes, bit);
      const honest = buildMessageView('honest', bit, sender.a, receiver.r);
      expect(toHex(honest.A)).toBe(sender.AHex);
      expect(toHex(honest.B)).toBe(receiver.BHex);
      const torsion = Point.fromHex(ED25519_TORSION_SUBGROUP[3]!).toBytes();
      const cheated = receiverChoose(torsion, bit);
      const malicious = buildMessageView('malicious-sender', bit, 1n, cheated.r);
      expect(toHex(malicious.A)).toBe(toHex(torsion));
      expect(toHex(malicious.B)).toBe(cheated.BHex);
    }
  });

  it('draws a fresh fair bit and fresh scalars in every default game', async () => {
    for (const mode of ['honest', 'malicious-sender'] as const) {
      const As = new Set<string>();
      const Bs = new Set<string>();
      const bits = new Set<number>();
      for (let index = 0; index < 40; index += 1) {
        const game = createOtChallenge(mode);
        const view = await game.oracles.message(null) as unknown as { A: Uint8Array; B: Uint8Array };
        As.add(toHex(view.A));
        Bs.add(toHex(view.B));
        bits.add((await game.finish(0)).distinguishing!.bit);
      }
      expect(As.size).toBe(mode === 'honest' ? 40 : 1);
      expect(Bs.size).toBe(40);
      expect([...bits].sort()).toEqual([0, 1]); // fails with chance 2^-39
    }
  });

  it('the subgroup test wins every malicious-sender game and always answers 0 against an honest sender', async () => {
    const subgroupTest = (B: Uint8Array): 0 | 1 => (Point.fromBytes(B).isTorsionFree() ? 0 : 1);
    for (let index = 0; index < 12; index += 1) {
      const malicious = createOtChallenge('malicious-sender');
      const cheated = await malicious.oracles.message(null) as unknown as { B: Uint8Array };
      expect((await malicious.finish(subgroupTest(cheated.B))).won).toBe(true);
      const honest = createOtChallenge('honest');
      const valid = await honest.oracles.message(null) as unknown as { B: Uint8Array };
      expect(subgroupTest(valid.B)).toBe(0);
    }
  });
});
