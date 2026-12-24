import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. scripts/reading-sync.mjs
 * writes that list into index.html and README.md (npm run reading:write). Relevant sections were
 * read before the notes of the five original sources were written, and their Crossref metadata was
 * checked on 12 December 2026. The three papers added on 24 December 2026 were checked against
 * OpenAlex (docs/doi-verification.json). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The three sources the Challenge card cites, by DOI, with the short names its links show. */
const SIMPLEST = '10.1007/978-3-319-22174-8_3';
const RFC7748 = '10.17487/rfc7748';
const REVISITED = '10.1016/j.ipl.2020.105975';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [SIMPLEST]: 'Chou and Orlandi (2015)',
  [RFC7748]: 'RFC 7748 (2016)',
  [REVISITED]: 'Genç, Iovino and Rial (2020)',
};

function paperFromList(doi: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  if (!record) throw new Error(`The Challenge cites ${doi}, which is not in src/reading.json.`);
  return {
    doi: record.doi,
    cite: record.citation.replace(/\.$/, ''),
    short: SHORT_NAMES[doi]!,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

/** The Challenge card's own sentences. The same sentences close those sources' notes in
 * src/reading.json; src/reading.test.ts holds the two together. */
export const CARD_NOTES = {
  challenge: [
    { paper: SIMPLEST, why: 'The protocol of this Challenge. It is defined for a group of prime order, as in the honest exercise.' },
    { paper: RFC7748, why: 'Section 4.1 gives edwards25519, the order of its prime-order subgroup (the number L in the worked solution) and the cofactor 8. Section 6.1 describes a different check that belongs to X25519 only: reject an all-zero shared secret.' },
    { paper: REVISITED, why: 'A later look at the security proof of the same protocol. A good result in the honest exercise is a measurement, not a proof that the whole protocol is secure.' },
  ],
} as const;

const CARD_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((doi) => [doi, paperFromList(doi)])),
  exhibits: CARD_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof CARD_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card);
}
