import { runFullOT } from './ot';
export function andosSection():string{return `<section id="andos" class="section" tabindex="-1" aria-labelledby="andos-heading"><div class="container"><h2 id="andos-heading">E. All-or-nothing disclosure: choose privately</h2><div class="subsection"><p>In the 1986 work of Brassard, Crépeau and Robert, a sender holds several secrets. The receiver chooses one without revealing which, and must not learn information about the others. This is the private-selection goal associated with <strong>1-out-of-n oblivious transfer</strong>.</p><p>Here is the two-message case using this exhibit’s existing curve arithmetic and AES-GCM. Choose an archive capsule, recover its message, then attempt to decrypt the other ciphertext with the same receiver key.</p><div class="controls"><button class="btn" id="andos-zero">Choose capsule 0: North archive</button><button class="btn" id="andos-one">Choose capsule 1: South archive</button><button class="btn" id="andos-reset" disabled>New teaching session</button></div><div id="andos-result" class="note" role="status" aria-live="polite">Choose one capsule. Only one selection is available in this teaching session.</div><details><summary>Inspect the exchanged public points</summary><pre id="andos-transcript">No exchange yet.</pre></details><p><strong>What the result establishes:</strong> the opened plaintext matches the selected capsule, and the unselected ciphertext rejects that receiver key. This is an execution check, not a proof against every malicious strategy. Both parties are simulated in one browser; the operator can inspect all secrets.</p><p><strong>Keep the scope precise:</strong> this uses the demo’s simplified Chou–Orlandi KDF and existing validation limits explained in Section B1 and the README. It does not implement the original 1986 construction or general 1-out-of-n OT. A new authorized transfer could disclose another message; OT alone is not a payment system or a lifetime one-purchase restriction.</p><p><strong>Different questions:</strong> an all-or-nothing transform changes data encoding; fair exchange concerns whether both parties receive their promised items. Neither is the private-choice property illustrated here.</p><p>Sources: <a href="https://doi.org/10.1007/3-540-47721-7_17" target="_blank" rel="noopener">Brassard, Crépeau &amp; Robert, All-or-Nothing Disclosure of Secrets (CRYPTO ’86; proceedings 1987)</a> · <a href="https://eprint.iacr.org/2015/267" target="_blank" rel="noopener">Chou &amp; Orlandi, The Simplest Protocol for Oblivious Transfer (2015)</a>.</p><p><a href="https://crypto-lab.systemslibrarian.dev/learn/applied-cryptography/#chapter-23">Return to the reading path, Chapter 23</a> · <a href="https://crypto-lab.systemslibrarian.dev/learn/fair-exchange/">Compare with the Fair Exchange Workshop</a></p></div></div></section>`;}
const capsules = [
  'North archive: fictional access phrase CEDAR-17',
  'South archive: fictional access phrase AMBER-42',
] as const;

export function setupAndos(): void {
  const north = document.querySelector<HTMLButtonElement>('#andos-zero')!;
  const south = document.querySelector<HTMLButtonElement>('#andos-one')!;
  const reset = document.querySelector<HTMLButtonElement>('#andos-reset')!;
  const status = document.getElementById('andos-result')!;
  const points = document.getElementById('andos-transcript')!;
  status.tabIndex = -1;
  let busy = false;
  let used = false;

  function updateControls(): void {
    north.disabled = south.disabled = busy || used;
    reset.disabled = busy || !used;
  }

  async function choose(choice: 0 | 1): Promise<void> {
    if (busy || used) return;
    const selected = choice === 0 ? north : south;
    busy = true;
    status.textContent = 'Computing a fresh transfer and checking both ciphertexts…';
    if (document.activeElement === selected) status.focus();
    updateControls();
    try {
      const result = await runFullOT(capsules[0], capsules[1], choice);
      used = true;
      if (result.decrypted !== capsules[choice]) {
        status.textContent = `Transfer check failed. Selected plaintext did not match capsule ${choice}. Start a new teaching session to retry.`;
        return;
      }
      if (!result.otherFailed) {
        status.textContent = 'Transfer check failed. The unselected ciphertext unexpectedly opened. Start a new teaching session to retry.';
        return;
      }

      status.textContent = `Selected capsule ${choice}: ${result.decrypted}. Unselected ciphertext: authentication rejected under the receiver’s key.`;
      points.textContent = JSON.stringify({
        senderPublicPoint: result.sender.AHex,
        receiverPublicPoint: result.receiver.BHex,
        note: 'Only the exchanged public points are shown here. The transfer also sends both ciphertexts with their IVs. The displayed points alone do not prove privacy.',
      }, null, 2);
    } catch (error) {
      status.textContent = 'Transfer failed: ' + (error instanceof Error ? error.message : 'Unknown error');
    } finally {
      busy = false;
      updateControls();
      if (document.activeElement === status) (used ? reset : selected).focus();
    }
  }

  north.onclick = () => void choose(0);
  south.onclick = () => void choose(1);
  reset.onclick = () => {
    if (busy) return;
    const resetHadFocus = document.activeElement === reset;
    used = false;
    status.textContent = 'New teaching session. Choose one capsule; a fresh transfer can disclose another message.';
    points.textContent = 'No exchange yet.';
    updateControls();
    if (resetHadFocus) north.focus();
  };
  updateControls();
}
