import { expect, test } from '@playwright/test';
import { assertThisLab } from './identity';

const expected = [
  ['doi:10.1007/978-3-319-22174-8_3', 'https://doi.org/10.1007/978-3-319-22174-8_3'],
  ['doi:10.1007/978-3-540-45146-4_9', 'https://doi.org/10.1007/978-3-540-45146-4_9'],
  ['doi:10.1007/3-540-47721-7_17', 'https://doi.org/10.1007/3-540-47721-7_17'],
  ['doi:10.1016/j.ipl.2020.105975', 'https://doi.org/10.1016/j.ipl.2020.105975'],
  ['doi:10.1109/csf.2019.00013', 'https://doi.org/10.1109/csf.2019.00013'],
  ['doi:10.1007/978-3-662-47989-6_35', 'https://doi.org/10.1007/978-3-662-47989-6_35'],
  ['doi:10.17487/rfc7748', 'https://doi.org/10.17487/rfc7748'],
  ['doi:10.6028/NIST.SP.800-38D', 'https://doi.org/10.6028/NIST.SP.800-38D'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await assertThisLab(page, '.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
  await expect(section).toBeVisible();
});
