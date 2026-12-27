import { expect, test } from '@playwright/test';
import { scan } from './gate';

test('choice privacy distinguishes evidence from the uniform guessing baseline', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#section-b');
  const section = page.locator('#section-b');
  await expect(section).toContainText('The point gives the sender no additional evidence about the choice.');
  await expect(section).toContainText('For a choice drawn uniformly from n options');
  await expect(section.locator('.audit-answer').first()).toContainText('A sender with prior information about the choice can still use that information.');
});

test('the ordinary sender and receiver actions retain keyboard focus', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#section-b');
  const sender = page.locator('#btn-sender-init');
  const receiver = page.locator('#btn-receiver-choose');
  await page.locator('#m0-input').fill('Library\n📚');
  await page.locator('#m1-input').fill('é');
  await sender.press('Enter');
  await expect(sender).toBeFocused();
  await expect(receiver).toBeEnabled();
  await expect(sender).toBeFocused();

  await page.locator('#choice-1').check();
  await receiver.press('Space');
  await expect(receiver).toBeFocused();
  await expect(page.locator('#receiver-output .recovered-text')).toHaveText('é');
  await expect(page.locator('#sr-status')).toContainText('the receiver read M1');
  await expect(page.locator('#sr-status')).toContainText('Both routes derived the same chosen key.');
  await expect(receiver).toBeFocused();
  await expect(receiver).toBeDisabled();
  await expect(page.locator('#ot-gcm-byte-count')).toContainText('Sealed lengths: 28 and 18 bytes');
  await expect(sender).toBeEnabled();
  await scan(page, '#section-b');
});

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

test('ordinary transfer preserves the exact recovered text and its UTF-8 length', async ({ page }) => {
  await page.goto('./#section-b');
  const sender = page.locator('#btn-sender-init');
  const receiver = page.locator('#btn-receiver-choose');
  const message = '  A\u0000é\n📚  ';
  await page.locator('#m0-input').fill(message);
  await page.locator('#m1-input').fill('Z');
  await sender.press('Enter');
  await expect(receiver).toBeEnabled();
  await page.locator('#choice-0').check();
  await receiver.press('Enter');

  const recovered = page.locator('#receiver-output .recovered-text');
  await expect(recovered).toBeVisible();
  expect(await recovered.textContent()).toBe(message);
  const lengths = page.locator('#ot-gcm-byte-count');
  await expect(lengths).toContainText(`Sealed lengths: ${Buffer.byteLength(message) + 16} and 17 bytes`);
  await expect(lengths).toContainText('12-byte IV');
  await expect(sender).toBeEnabled();
  await sender.press('Enter');
  await expect(recovered).toHaveCount(0);
});
