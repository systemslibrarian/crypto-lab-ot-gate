import { expect, test } from '@playwright/test';

test('an interrupted decrypt leaves the transfer check incomplete', async ({ page }) => {
  await page.addInitScript(() => {
    const decrypt = SubtleCrypto.prototype.decrypt;
    let attempts = 0;
    SubtleCrypto.prototype.decrypt = async function (...args) {
      if (++attempts === 2) throw new DOMException('Test interruption', 'AbortError');
      return decrypt.apply(this, args);
    };
  });
  await page.goto('.');
  await page.locator('#btn-sender-init').click();
  await page.locator('#btn-receiver-choose').click();
  await expect(page.locator('#demo-status')).toContainText('hit an error and stopped');
  await expect(page.locator('#privacy-audit')).toBeHidden();
  await expect(page.locator('#demo-status')).not.toHaveClass(/complete/);
  await expect(page.locator('#btn-sender-init')).toBeEnabled();
  await expect(page.locator('#btn-receiver-choose')).toBeDisabled();
});
