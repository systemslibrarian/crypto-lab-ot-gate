import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { CARD_NOTES, READING_LIST, withReading } from './reading';

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), 'utf8');
const page = read('../index.html');
const main = read('./main.ts');
const sources = [main, read('./ui-ext.ts'), read('./andos.ts')].join('\n');

/** The regions the labels and notes name, with the element id of each on the page. */
const REGION_IDS: Readonly<Record<string, string>> = {
  'Simplest OT protocol': 'section-b',
  'Correctness and security': 'section-c',
  'OT extension': 'ot-extension',
  Challenge: 'challenge',
  // Section C3 states the unique-IV, validation and side-channel conditions.
  'Implementation caveats': 'section-c',
};

describe('Further reading data', () => {
  it('pins all five verified DOI records', () => {
    expect(READING_LIST.map((record) => record.doi)).toEqual([
      '10.1007/978-3-319-22174-8_3',
      '10.1007/978-3-540-45146-4_9',
      '10.1016/j.ipl.2020.105975',
      '10.17487/rfc7748',
      '10.6028/NIST.SP.800-38D',
    ]);
    expect(READING_LIST).toHaveLength(5);
  });

  it('names only real page or Challenge regions', () => {
    const named = new Set<string>();
    for (const record of READING_LIST) {
      for (const label of record.label.split(', ')) {
        named.add(label);
        expect(record.note).toContain(`${label}: `);
        expect(sources).toContain(`id="${REGION_IDS[label]}"`);
      }
    }
    expect([...named].sort()).toEqual(Object.keys(REGION_IDS).sort());

    // The exhibit strip links every section of the page, in page order, and the Challenge last.
    const strip = main.slice(main.indexOf('const EXHIBITS'), main.indexOf('function exhibitStrip'));
    const linked = [...strip.matchAll(/\bid: '([^']+)'/g)].map((match) => match[1]);
    expect(linked).toEqual(['section-a', 'section-b', 'section-c', 'section-d', 'andos', 'challenge']);
    const sections = [...sources.matchAll(/<section id="([^"]+)" class="section/g)].map((match) => match[1]);
    expect([...linked].sort()).toEqual([...sections].sort());

    // The Challenge card cites three of the same records, with the sentence that closes each note.
    const card = withReading('challenge', { construction: '', game: '', budget: '', predict: '' });
    expect(card.notes).toHaveLength(CARD_NOTES.challenge.length);
    CARD_NOTES.challenge.forEach(({ paper, why }, index) => {
      const record = READING_LIST.find((entry) => entry.doi === paper);
      expect(record?.note.endsWith(`Challenge: ${why}`)).toBe(true);
      expect(card.notes?.[index]).toBe(`Read: ${record?.citation} ${why}`);
      expect(card.links?.[index]?.href).toBe(`https://doi.org/${paper}`);
    });
  });

  it('renders matching visible DOI text and hrefs', () => {
    const markup = page.slice(
      page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
      page.indexOf('<!-- END GENERATED FURTHER READING -->'),
    );
    for (const { doi } of READING_LIST) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
    }
  });
});
