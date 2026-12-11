import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import {auditControlNames,formatControlNameFailures} from './control-names';
test('ANDOS bridge runs actual OT for both choices in separate sessions',async({page})=>{
 await page.setViewportSize({width:390,height:850});await page.goto('./#andos');
 await page.locator('#andos-zero').click();await expect(page.locator('#andos-result')).toContainText('North archive: fictional access phrase CEDAR-17');await expect(page.locator('#andos-result')).toContainText('authentication rejected');
 await expect(page.locator('#andos-one')).toBeDisabled();await page.locator('#andos-reset').click();await page.locator('#andos-one').click();
 await expect(page.locator('#andos-result')).toContainText('South archive: fictional access phrase AMBER-42');await expect(page.locator('#andos-result')).toContainText('authentication rejected');
 const points = JSON.parse((await page.locator('#andos-transcript').textContent())!);
 expect(points.senderPublicPoint).toMatch(/^[0-9a-f]{64}$/);
 expect(points.receiverPublicPoint).toMatch(/^[0-9a-f]{64}$/);
 expect(points.note).toContain('The transfer also sends both ciphertexts with their IVs.');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)).toBe(true);
 expect((await new AxeBuilder({page}).include('#andos').withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze()).violations).toEqual([]);
 // axe's `label` rule accepts a bare `placeholder` as an accessible name, so a
 // deleted label can leave this gate green. See `control-names.ts`.
 expect(formatControlNameFailures(await auditControlNames(page)),'form controls named only by placeholder/title').toEqual([]);
});

test('ANDOS withholds a success result when the selected plaintext does not match', async ({ page }) => {
 await page.goto('./#andos');
 await page.evaluate(() => {
   const decrypt = crypto.subtle.decrypt;
   crypto.subtle.decrypt = async function () {
     crypto.subtle.decrypt = decrypt;
     return new TextEncoder().encode('Wrong classroom value').buffer;
   };
 });
 await page.locator('#andos-zero').click();
 const status = page.locator('#andos-result');
 await expect(status).toContainText('Selected plaintext did not match capsule 0');
 await expect(status).not.toContainText('authentication rejected');
 await expect(page.locator('#andos-transcript')).not.toContainText('senderPublicPoint');
 await expect(page.locator('#andos-one')).toBeDisabled();
 await page.locator('#andos-reset').click();
 await page.locator('#andos-one').click();
 await expect(status).toContainText('South archive: fictional access phrase AMBER-42');
 await expect(status).toContainText('authentication rejected');
});

test('ANDOS moves keyboard focus through choice, result, and reset', async ({ page }) => {
  await page.goto('./#andos');
  const north = page.locator('#andos-zero');
  const south = page.locator('#andos-one');
  const reset = page.locator('#andos-reset');
  const status = page.locator('#andos-result');

  await north.focus();
  await page.keyboard.press('Enter');
  await expect(status).toContainText('CEDAR-17');
  await expect(reset).toBeFocused();

  await page.keyboard.press('Enter');
  await expect(north).toBeFocused();
  await expect(page.locator('#andos-transcript')).toHaveText('No exchange yet.');
  await expect(status).toContainText('New teaching session');

  await page.keyboard.press('Tab');
  await expect(south).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(status).toContainText('AMBER-42');
  await expect(reset).toBeFocused();
});

test('ANDOS leaves focus alone after a learner tabs away during a transfer', async ({ page }) => {
  await page.goto('./#andos');
  await page.evaluate(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = async (...args) => {
      crypto.subtle.encrypt = encrypt;
      await new Promise<void>((resolve) => {
        document.addEventListener('continue-classroom-transfer', () => resolve(), { once: true });
      });
      return encrypt(...args);
    };
  });
  const status = page.locator('#andos-result');
  const inspect = page.locator('#andos summary');
  await page.locator('#andos-zero').focus();
  await page.keyboard.press('Enter');
  await expect(status).toBeFocused();
  await expect(status).toContainText('Computing a fresh transfer');
  await page.keyboard.press('Tab');
  await expect(inspect).toBeFocused();

  await page.evaluate(() => document.dispatchEvent(new Event('continue-classroom-transfer')));
  await expect(status).toContainText('CEDAR-17');
  await expect(inspect).toBeFocused();
});
