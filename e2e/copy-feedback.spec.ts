import { expect, test } from '@playwright/test';
import { scan } from './gate';

test('ordinary sender copy reports failure and recovery without renaming the button', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    let attempts = 0;
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (value: string) => {
          if (++attempts === 1) throw new DOMException('Clipboard denied', 'NotAllowedError');
          document.body.dataset.clipboardValue = value;
        },
      },
    });
  });

  await page.goto('./#section-b');
  await page.locator('#btn-sender-init').press('Enter');
  await expect(page.locator('#btn-receiver-choose')).toBeEnabled();
  await page.locator('#btn-receiver-choose').press('Enter');
  await expect(page.locator('#privacy-audit')).toBeVisible();
  const narration = await page.locator('#sr-status').textContent();
  expect(narration).toContain('Key reconciliation');

  const name = 'Copy A = aG (sent to receiver) value';
  const block = page.locator('#sender-output .hex-block').filter({
    has: page.getByRole('button', { name, exact: true }),
  });
  const copy = block.getByRole('button', { name, exact: true });
  const status = block.getByRole('status');
  const publishedPoint = (await block.locator('.hex-value').textContent())?.trim();
  expect(publishedPoint).toMatch(/^[0-9a-f]{64}$/i);
  await copy.press('Enter');
  await expect(status).toHaveText('Copy failed. Check your clipboard permissions and try again.');
  await expect(copy).toBeFocused();
  await expect(page.locator('body')).not.toHaveAttribute('data-clipboard-value');
  await copy.press('Enter');
  await expect(status).toHaveText('Copied.');
  await expect(page.locator('body')).toHaveAttribute('data-clipboard-value', publishedPoint!);
  await expect(copy).toBeFocused();
  await expect(page.locator('#sr-status')).toHaveText(narration!);
  await scan(page, '#section-b');
});
