import { describe, expect, it } from 'vitest';
import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading';

describe('Further reading data', () => {
  it('pins all five verified DOI records', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => paper.doi)).toEqual([
      '10.1007/978-3-319-22174-8_3',
      '10.1007/978-3-540-45146-4_9',
      '10.1016/j.ipl.2020.105975',
      '10.17487/rfc7748',
      '10.6028/NIST.SP.800-38D',
    ]);
    expect(readingEntries(READING_DATA)).toHaveLength(5);
  });

  it('names only real page or Challenge regions', () => {
    expect(Object.keys(READING_DATA.exhibits)).toEqual([
      'protocol',
      'security',
      'extension',
      'challenge',
      'implementation',
    ]);
  });

  it('renders matching visible DOI text and hrefs', () => {
    const markup = renderReadingSection(READING_DATA);
    for (const paper of Object.values(READING_DATA.papers)) {
      expect(markup).toContain(`href="https://doi.org/${paper.doi}"`);
      expect(markup).toContain(`>doi:${paper.doi}</a>`);
    }
  });
});
