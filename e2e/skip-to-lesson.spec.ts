import { expect, test } from '@playwright/test';

for (const [width, font] of [[390, 16], [900, 32]] as const) {
  test(`Skip to content focuses the lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 850 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./');
    await page.addStyleTag({ content: `html { font-size: ${font}px; }` });
    const lesson = page.getByRole('main');
    await page.keyboard.press('Tab');
    const skip = page.getByRole('link', { name: 'Skip to content', exact: true });
    await expect(skip).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(lesson).toBeFocused({ timeout: 1500 });
    await expect(page).toHaveURL(/#lesson-content$/);
    await page.keyboard.press('Tab');
    await expect.poll(() => lesson.evaluate(element => element.contains(document.activeElement))).toBe(true);
  });
}
