import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('ordinary exhibit links focus their destinations and preserve browser history', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  for (const id of ['section-a', 'section-b', 'section-c', 'section-d', 'andos']) {
    const link = page.getByRole('navigation', { name: 'Exhibits' }).locator(`a[href="#${id}"]`);
    await link.focus();
    await link.press('Enter');
    await expect(page).toHaveURL(new RegExp(`#${id}$`));
    await expect(page.locator(`#${id}`)).toBeFocused({ timeout: 1200 });
    await page.goBack();
    await expect(page).not.toHaveURL(/#(?:section-[a-d]|andos)$/);
  }
});

test('keyboard entry from the contents reaches the ordinary lesson controls', async ({ page }) => {
  await page.goto('./');
  const link = page.locator('.exhibit-strip-item[href="#andos"]');
  await link.focus();
  await link.press('Enter');
  await expect(page.locator('#andos')).toBeFocused({ timeout: 1200 });
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: /Choose capsule 0/ })).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('.exhibit-strip').include('#andos')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
