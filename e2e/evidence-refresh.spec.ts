import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { scan } from './gate';

test('OT extension shows digest and payload widths and clears a verdict before rechecking', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.locator('#section-d')).toContainText('each receiver choice selects one of the sender’s two messages');
  await expect(page.locator('#section-d')).toContainText(/information-theoretic protocols can\s+evaluate general circuits using secret sharing/);
  await expect(page.locator('#ext-check')).toBeDisabled();
  await page.locator('#ext-base').click();
  await expect(page.locator('#ext-extend')).toBeEnabled();
  await page.locator('#ext-extend').click();
  await expect(page.locator('#ext-check')).toBeEnabled();
  await expect(page.locator('#ext-verdict')).toBeHidden();
  await page.locator('#ext-check').click();
  await expect(page.locator('#ext-verdict')).toContainText('ALL 1,000 CHOSEN MESSAGES RECOVERED');
  await expect(page.locator('#ext-wrong-verdict')).toContainText('1,000 / 1,000 OTHER CANDIDATES DIFFERED');
  await expect(page.locator('#ext-check')).toBeEnabled();

  const checking = await page.evaluate(() => {
    document.querySelector<HTMLButtonElement>('#ext-check')!.click();
    return {
      chosen: document.querySelector<HTMLElement>('#ext-verdict')!.hidden,
      other: document.querySelector<HTMLElement>('#ext-wrong-verdict')!.hidden,
      count: document.querySelector('#ext-correct-count')!.textContent,
    };
  });
  expect.soft(checking).toEqual({ chosen: true, other: true, count: '—' });
  await expect(page.locator('#ext-verdict')).toContainText('ALL 1,000 CHOSEN MESSAGES RECOVERED');
  await expect(page.locator('#ext-wrong-verdict')).toContainText('1,000 / 1,000 OTHER CANDIDATES DIFFERED');

  const details = page.locator('.ext-hash-work');
  await details.locator('summary').click();
  const prefix = Buffer.alloc(5);
  prefix.writeUInt32BE(Number(await page.locator('#ext-hash-index').textContent()));
  prefix[4] = Number(await page.locator('#ext-hash-choice').textContent());
  const row = Buffer.from((await page.locator('#ext-hash-u').textContent())!, 'hex');
  expect(row).toHaveLength(16);
  const digest = createHash('sha256').update(prefix).update(row).digest('hex');
  await expect(page.locator('#ext-hash-receiver')).toHaveText(digest);
  await expect(page.locator('#ext-hash-sender')).toHaveText(digest);
  await expect.soft(details).toContainText('Only the first 16 bytes of each 32-byte digest mask the 16-byte payload');
  await scan(page, '#ot-extension');
});

test('keyboard focus survives extension, checking, and a receiver choice edit', async ({ page }) => {
  await page.goto('./#ot-extension');
  const base = page.locator('#ext-base');
  const extend = page.locator('#ext-extend');
  const check = page.locator('#ext-check');
  const verdict = page.locator('#ext-verdict');

  await base.press('Enter');
  await expect(extend).toBeEnabled();
  await expect(base).toBeFocused();
  await extend.press('Enter');
  await expect(check).toBeEnabled();
  await expect(extend).toBeFocused();
  await check.press('Enter');
  await expect(verdict).toContainText('ALL 1,000 CHOSEN MESSAGES RECOVERED');
  await expect(check).toBeFocused();

  const choices = page.locator('.ext-choice-bit');
  const first = choices.first();
  const wasPressed = await first.getAttribute('aria-pressed');
  await first.press('Space');
  await expect(first).toHaveAttribute('aria-pressed', wasPressed === 'true' ? 'false' : 'true');
  await expect(first).toBeFocused();
  await expect(verdict).toBeHidden();
  await expect(check).toBeDisabled();
  await page.keyboard.press('Tab');
  await expect(choices.nth(1)).toBeFocused();
});
