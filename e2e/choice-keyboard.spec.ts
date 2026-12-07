import { expect, test } from '@playwright/test';
import { scan } from './gate';

test('choice-hiding match keeps the next action reachable by keyboard', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#section-c');
  const deal = page.locator('#btn-ddh');
  const reset = page.locator('#btn-ddh-reset');
  const slots = page.locator('.ddh-point');

  await deal.focus();
  for (let round = 1; round <= 10; round++) {
    await page.keyboard.press('Enter');
    await expect(slots.first()).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(slots.nth(1)).toBeFocused();
    await page.keyboard.press('Space');
    await expect(page.locator('#ddh-round')).toHaveText(String(round));
    await expect(round < 10 ? deal : reset).toBeFocused();
  }
  await scan(page, '#section-c');
  await page.keyboard.press('Enter');
  await expect(deal).toBeFocused();
  await expect(page.locator('#ddh-round')).toHaveText('0');
  await expect(slots).toHaveCount(0);
});
