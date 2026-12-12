import { ED25519_TORSION_SUBGROUP, ed25519 } from '@noble/curves/ed25519.js';
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { multiplyPoint, randomScalar } from '../ot';

const Point = ed25519.Point;
const G = Point.BASE;
const TORSION = Point.fromHex(ED25519_TORSION_SUBGROUP[3]!);

export type OtChallengeMode = 'honest' | 'malicious-sender';

export interface OtChallengeView {
  readonly mode: OtChallengeMode;
  readonly A: Uint8Array;
  readonly B: Uint8Array;
}

export function sampleFairBit(
  fill: (target: Uint8Array<ArrayBuffer>) => void = (target) => { crypto.getRandomValues(target); },
): 0 | 1 {
  const target = new Uint8Array(new ArrayBuffer(1));
  fill(target);
  return (target[0]! & 1) as 0 | 1;
}

export function buildMessageView(
  mode: OtChallengeMode,
  bit: 0 | 1,
  senderScalar: bigint,
  receiverScalar: bigint,
): OtChallengeView {
  if (mode !== 'honest' && mode !== 'malicious-sender') throw new TypeError('Unknown OT Challenge mode.');
  if (bit !== 0 && bit !== 1) throw new TypeError('The hidden choice must be 0 or 1.');
  const A = mode === 'honest' ? G.multiply(senderScalar) : TORSION;
  const rG = multiplyPoint(G, receiverScalar);
  const B = bit === 0 ? rG : A.add(rG);
  return { mode, A: A.toBytes(), B: B.toBytes() };
}

function readGuess(raw: unknown): 0 | 1 {
  if (raw === 0 || raw === 1) return raw;
  throw new TypeError('adversary(oracle) must return the integer 0 or 1.');
}

export function createOtChallenge(
  mode: OtChallengeMode,
  options: {
    readonly randomBit?: () => 0 | 1;
    readonly sampleSenderScalar?: () => bigint;
    readonly sampleReceiverScalar?: () => bigint;
  } = {},
): StudentGame<0 | 1> {
  const bit = (options.randomBit ?? sampleFairBit)();
  const senderScalar = (options.sampleSenderScalar ?? (() => randomScalar(true)))();
  const receiverScalar = (options.sampleReceiverScalar ?? (() => randomScalar(false)))();
  const view = buildMessageView(mode, bit, senderScalar, receiverScalar);
  const transcript: StudentQuery[] = [];
  let queried = false;
  let closed = false;
  let failure: Error | undefined;

  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };

  return {
    oracles: Object.freeze({
      message: async (argument: unknown) => {
        checkOpen();
        if (argument !== null) return fail(new TypeError('Call message(None).'));
        if (queried) return fail(new Error('This game allows one message(None) call.'));
        queried = true;
        transcript.push({
          method: 'message',
          input: 'no input',
          output: 'mode and canonical 32-byte Edwards encodings A and B',
        });
        return structuredClone(view) as unknown as WireValue;
      },
    }),
    parseResult: readGuess,
    finish: (answer: 0 | 1) => {
      checkOpen();
      const guess = readGuess(answer);
      closed = true;
      return {
        won: guess === bit,
        title: guess === bit ? 'Correct receiver choice' : 'Incorrect receiver choice',
        detail: `Your guess was ${guess}; the receiver choice was ${bit}.`,
        queries: transcript.map((entry) => ({ ...entry })),
        distinguishing: { bit, guess },
        record: { mode },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
