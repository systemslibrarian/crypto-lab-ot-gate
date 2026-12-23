import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the idle lesson explains local permissions at the Python kit download', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#challenge');
  const notice = page.locator('#student-runtime-help');
  const kit = page.getByRole('link', { name: 'Download the Python kit' });

  await expect(notice).toBeVisible();
  await expect(notice).toContainText('local account’s permissions');
  await expect(notice).toContainText('Run only your own or trusted Python files');
  await expect(kit).toHaveAttribute('href', 'ot-gate-python-kit.zip');
  await expect(kit).toHaveAccessibleDescription(/local account’s permissions/);
  await expect(page.locator('#student-python-fallback a')).toHaveAttribute('aria-describedby', 'student-runtime-help');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'ready');

  const result = await new AxeBuilder({ page }).include('#student-runtime-help').include('#student-python-kit')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
