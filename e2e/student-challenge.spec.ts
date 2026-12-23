import { expect, test, type Page } from '@playwright/test';
import { scan } from './gate';
import { assertThisLab } from './identity';

const HONEST_BASELINE = `def adversary(oracle) -> int:
    oracle.message(None)
    return 0
`;

const TORSION_SOLUTION = `P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)
L = 2**252 + 27742317777372353535851937790883648493

def decode(point_bytes):
    encoded = int.from_bytes(point_bytes, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    y2 = y * y % P
    x2 = (y2 - 1) * pow(D * y2 + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * I % P
    if x & 1 != sign:
        x = P - x
    return x, y

def add(left, right):
    x1, y1 = left
    x2, y2 = right
    product = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + y1 * x2) * pow(1 + product, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - product, P - 2, P) % P
    return x3, y3

def multiply(point, scalar):
    result = (0, 1)
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result

def adversary(oracle) -> int:
    view = oracle.message(None)
    return 0 if multiply(decode(view["B"]), L) == (0, 1) else 1
`;

async function enter(page: Page): Promise<void> {
  await assertThisLab(page, '#challenge');
  await expect(page.locator('#student-code')).toBeVisible();
}

async function select(page: Page, id: 'honest' | 'malicious-sender'): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
  await expect(page.locator('#student-exercise')).toHaveValue(id);
}

async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe.serial('shared Python Challenge', () => {
  test.describe.configure({ timeout: 240_000 });

  test('uses the standard entry, anchors, control order and immutable runtime pins', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pythonRequests.push(request.url());
    });
    await assertThisLab(page, '.');
    const callout = page.locator('.challenge-callout');
    await expect(callout).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('.cl-hero + .challenge-callout')).toHaveCount(1);
    await callout.locator('a').click();
    await expect(page).toHaveURL(/#challenge$/);
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Distinguish');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def adversary\(oracle\) -> int:/);
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'ot-gate-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('torsion attack wins exactly and honest subgroup mode stays at the fair-bit baseline', async ({ page }) => {
    await enter(page);
    await select(page, 'malicious-sender');
    await page.locator('#student-code').fill(TORSION_SOLUTION);
    expect(await runBatch(page, 10)).toBe(10);

    await select(page, 'honest');
    await page.locator('#student-code').fill(HONEST_BASELINE);
    const wins = await runBatch(page, 24);
    expect(wins).toBeGreaterThanOrEqual(4);
    expect(wins).toBeLessThanOrEqual(20);
  });

  test('the worked subgroup test is the control: against an honest sender it always answers 0', async ({ page }) => {
    await enter(page);
    await select(page, 'honest');
    await page.locator('#student-worked summary').click();
    await page.locator('#student-load-worked').click();
    await expect(page.locator('#student-code')).toHaveValue(/multiply\(decode\(view\["B"\]\), L\) == \(0, 1\)/);
    // Binomial(24, 1/2): fewer than 4 or more than 20 wins has chance below 0.0003.
    const wins = await runBatch(page, 24);
    expect(wins).toBeGreaterThanOrEqual(4);
    expect(wins).toBeLessThanOrEqual(20);
    await expect(page.locator('#student-bit1-guess1')).toHaveText('0');
    await expect(page.locator('#student-bit0-guess1')).toHaveText('0');
    await expect(page.locator('#student-card')).toContainText('Can any program be right in more than half of the games?');
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicate runs are ignored', async ({ page }) => {
    await enter(page);
    await select(page, 'malicious-sender');
    await page.locator('#student-code').fill(TORSION_SOLUTION);
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill(HONEST_BASELINE);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('wrong return, invalid oracle call, exception and timeout fail closed, then recover', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def adversary(oracle) -> int:\n    return 2\n', 'must return the number 0 or 1'],
      ['def adversary(oracle) -> int:\n    oracle.message(0)\n    return 0\n', 'message(None)'],
      ['def adversary(oracle) -> int:\n    oracle.message(None)\n    oracle.message(None)\n    return 0\n', 'one message'],
      ['def adversary(oracle) -> int:\n    oracle.message()\n    return 0\n', 'message(None)'],
      ['def adversary(oracle) -> int:\n    return oracle.bit\n', "has no method 'bit'"],
      ["def adversary(oracle) -> int:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
    }
    // Python's True and False count as 1 and 0, on the page as in the kit.
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    oracle.message(None)\n    return True\n');
    expect(await runBatch(page, 10)).toBeGreaterThanOrEqual(0);
    await expect(page.locator('#student-bit0-guess0')).toHaveText('0');
    await expect(page.locator('#student-bit1-guess0')).toHaveText('0');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await select(page, 'malicious-sender');
    await page.locator('#student-code').fill(TORSION_SOLUTION);
    expect(await runBatch(page, 10)).toBe(10);
  });

  test('runtime-load failure names the cause and kit, sharing keeps code in the fragment without autorun', async ({ page, context }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill(HONEST_BASELINE);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'ot-gate-python-kit.zip');
    await page.unroute('**/pyodide/**');

    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    expect(new URL(link).hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(HONEST_BASELINE);
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef adversary(oracle) -> int:\n    return 0\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('complete and error states pass the production accessibility gate', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await enter(page);
    await select(page, 'malicious-sender');
    await page.locator('#student-code').fill(TORSION_SOLUTION);
    expect(await runBatch(page, 10)).toBe(10);
    await page.evaluate(() => window.scrollTo(0, 0));
    await scan(page, 'Challenge complete');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 2\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await page.evaluate(() => window.scrollTo(0, 0));
    await scan(page, 'Challenge error');
  });
});
