import {andosSection, setupAndos} from './andos';
import {extensionPanel, setupExtension} from './ui-ext';
import 'crypto-lab-hidden-bit/experiments/style.css';
import './style.css';
import { trackExhibitStrip } from './strip';
import { mountOtChallenge } from './student-challenge';
import {
  senderInit,
  receiverChoose,
  senderEncrypt,
  receiverDecrypt,
  tryDecrypt,
  runFullOT,
  generateDDHPoints,
  simulateDDHGuesses,
  reconcileKeys,
  bytesToHex,
  bigintToHex,
  type SenderState,
} from './ot';

// ═══════════════════════════════════════════════════════════════════════
//  Utility
// ═══════════════════════════════════════════════════════════════════════

function $(sel: string): HTMLElement {
  return document.querySelector(sel)!;
}

function truncHex(hex: string, n = 24): string {
  return hex.length > n ? hex.slice(0, n) + '…' : hex;
}

function delay(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// ═══════════════════════════════════════════════════════════════════════
//  HTML sections
// ═══════════════════════════════════════════════════════════════════════

function header(): string {
  return `
  <div class="container">
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">OT Gate</h1>
        <p class="cl-hero-sub">1-of-2 Oblivious Transfer · Simplest OT (Chou–Orlandi) · Edwards25519</p>
        <p class="cl-hero-desc">Run a classroom adaptation of Chou–Orlandi OT. Follow the curve-point exchange, read the chosen message, and see the UTF-8 byte lengths exposed by both ciphertexts.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Oblivious transfer is a building block for secure two-party computation. An application must also define what its outputs reveal and meet the security assumptions of its full protocol.</p>
      </aside>
    </header>
    <aside class="challenge-callout" aria-label="Challenge entry">
      <a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>
    </aside>
    ${exhibitStrip()}
  </div>`;
}

/** The exhibit strip: a numbered jump menu to sections A to E and the Challenge, in page order. */
const EXHIBITS: ReadonlyArray<{ id: string; title: string }> = [
  { id: 'section-a', title: 'What is Oblivious Transfer?' },
  { id: 'section-b', title: 'The Simplest OT Protocol' },
  { id: 'section-c', title: 'OT Correctness &amp; Security' },
  { id: 'section-d', title: 'OT in the MPC Ecosystem' },
  { id: 'andos', title: 'All-or-nothing disclosure' },
  { id: 'challenge', title: 'Challenge' },
];

function exhibitStrip(): string {
  const items = EXHIBITS.map(
    ({ id, title }, i) =>
      `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${title}</a></li>`,
  ).join('\n        ');
  return `<nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        ${items}
      </ol>
    </nav>`;
}

// ── Section A ────────────────────────────────────────────────────────

function sectionA(): string {
  return `
  <section id="section-a" class="section" tabindex="-1" aria-labelledby="heading-a">
    <div class="container">
      <h2 id="heading-a">A. What is Oblivious Transfer?</h2>
      <p><a href="#andos">Try the all-or-nothing disclosure exercise: choose an archive capsule →</a></p>

      <div class="subsection">
        <h3>A1. The Core Problem</h3>
        <p>A sender holds two messages: <strong>M<sub>0</sub></strong> and
           <strong>M<sub>1</sub></strong>. A receiver wants exactly one — say
           M<sub>b</sub> where b&nbsp;∈&nbsp;{0,&thinsp;1}. The constraints:</p>
        <ul>
          <li>The receiver obtains only the selected plaintext under the demo’s assumptions. The unpadded encrypted payloads reveal both messages’ UTF-8 byte lengths.</li>
          <li>The point B sent to the sender has the same distribution for either choice when the sender point is in the prime-order subgroup and the receiver samples a fresh uniform scalar. This claim covers the protocol message. Input validation and side channels matter in implementations.</li>
        </ul>
        <p>This seems impossible: if the receiver sends b to the sender, the sender
           learns the choice. If the sender sends both messages, the receiver gets
           both. OT solves this with cryptography.</p>

        <div class="ot-visual" role="img" aria-label="OT visual: The receiver chooses M0 and obtains its plaintext. The unchosen M1 plaintext stays hidden under the demo’s assumptions; its byte length is visible.">
          <div class="ot-visual-sender">
            <div class="ot-visual-label" style="color:var(--sender-color)">Sender</div>
            <div class="ot-visual-msg unlocked">M<sub>0</sub></div>
            <div class="ot-visual-msg locked">🔒 M<sub>1</sub></div>
          </div>
          <div class="ot-visual-channel" aria-hidden="true">
            <div class="ot-visual-arrow">→</div>
            <div class="ot-visual-label" style="color:var(--channel-color)">Channel</div>
          </div>
          <div class="ot-visual-receiver">
            <div class="ot-visual-label" style="color:var(--receiver-text)">Receiver</div>
            <div class="ot-visual-choice">b = 0</div>
            <div class="ot-visual-msg unlocked">M<sub>0</sub> ✓</div>
            <div class="ot-visual-msg hidden-msg">🔒 Hidden</div>
          </div>
        </div>
      </div>

      <div class="subsection">
        <h3>A2. Why OT Is Foundational</h3>
        <p>OT is <strong>complete for two-party computation</strong>: any function
           that two parties can compute securely can be built using OT as the only
           primitive. This was proven by <strong>Kilian&nbsp;(1988)</strong>.</p>
        <p>The key insight: OT lets two parties compute a function of their private
           inputs without revealing those inputs. In practice OT is the bottleneck in
           MPC protocols — <strong>OT extension</strong> protocols (like IKNP&nbsp;2003)
           generate millions of OTs efficiently from a small number of base OTs.</p>
        <p><strong>Examples:</strong></p>
        <ul>
          <li><strong>Private set intersection</strong> — does my contact list overlap with yours?</li>
          <li><strong>Password authentication</strong> — verify a password without the server learning it</li>
          <li><strong>Secure auctions</strong> — determine the winning bid without revealing losing bids</li>
        </ul>
      </div>

      <div class="subsection">
        <h3>A3. Flavors of OT</h3>
        <div class="table-wrapper" tabindex="0" role="region" aria-label="Flavors of oblivious transfer (scrollable table)">
          <table>
            <thead>
              <tr><th scope="col">Variant</th><th scope="col">Description</th><th scope="col">Use Case</th></tr>
            </thead>
            <tbody>
              <tr><td>1‑of‑2 OT</td><td>Receiver gets 1 of 2 messages</td><td>Foundational primitive</td></tr>
              <tr><td>1‑of‑n OT</td><td>Receiver gets 1 of n messages</td><td>Oblivious RAM</td></tr>
              <tr><td>k‑of‑n OT</td><td>Receiver gets k of n messages</td><td>Generalized selection</td></tr>
              <tr><td>OT extension (IKNP)</td><td>Generate m OTs from k base OTs</td><td>Practical MPC at scale</td></tr>
              <tr><td>Random OT</td><td>Messages are random — receiver learns one</td><td>Preprocessing for MPC</td></tr>
            </tbody>
          </table>
        </div>
        <p class="note">This demo implements <strong>1‑of‑2&nbsp;OT</strong> using
           the <strong>Simplest OT protocol</strong> (Chou-Orlandi&nbsp;2015).</p>
      </div>
    </div>
  </section>`;
}

// ── Section B ────────────────────────────────────────────────────────

function sectionB(): string {
  return `
  <section id="section-b" class="section" tabindex="-1" aria-labelledby="heading-b">
    <div class="container">
      <h2 id="heading-b">B. The Simplest OT Protocol</h2>

      <div class="subsection">
        <h3>B1. Protocol Description</h3>
        <p>Chou and Orlandi describe Simplest OT over a prime-order group. This lab instantiates it with the prime-order subgroup of <strong>Edwards25519</strong> and works directly with Edwards points. RFC 7748 specifies the separate X25519 interface.</p>

        <div class="term-key" role="note" aria-label="Terms used in this section">
          <p class="term-key-head">First, four terms this protocol leans on:</p>
          <ul class="term-list">
            <li>${gloss('scalar (a, r)', 'a big secret random number, ~253 bits. Kept private; never sent.')}</li>
            <li>${gloss('G — the base point', 'a fixed, public point on the curve that everyone agrees on.')}</li>
            <li>${gloss('a · P (scalar times point)', 'add point P to itself a times. Easy forward; reversing it (finding a from a·P) is the hard discrete-log problem.')}</li>
            <li>${gloss('H(…)', 'SHA-256 — hashes a curve point down to a 256-bit AES key.')}</li>
          </ul>
        </div>

        <div class="protocol-flow" role="img" aria-label="Protocol flow: Step 1 Sender generates scalar a and sends A=aG. Step 2 Receiver generates B based on choice bit b. Step 3 Sender derives keys k0 and k1, encrypts and sends E0 and E1. Step 4 Receiver derives key and decrypts chosen message.">
          <div class="flow-col flow-sender">
            <div class="flow-header" style="color:var(--sender-color)">Sender</div>
            <div class="flow-step">Generate scalar <em>a</em><br>Compute A&nbsp;=&nbsp;aG</div>
            <div class="flow-step">&nbsp;</div>
            <div class="flow-step">k<sub>0</sub>&nbsp;=&nbsp;H(a·B)<br>k<sub>1</sub>&nbsp;=&nbsp;H(a·(B−A))<br>Encrypt E<sub>0</sub>,&nbsp;E<sub>1</sub></div>
            <div class="flow-step">&nbsp;</div>
          </div>
          <div class="flow-col flow-channel">
            <div class="flow-header" style="color:var(--channel-color)">Channel</div>
            <div class="flow-step">A →</div>
            <div class="flow-step">← B</div>
            <div class="flow-step">(E<sub>0</sub>,&nbsp;E<sub>1</sub>) →</div>
            <div class="flow-step">&nbsp;</div>
          </div>
          <div class="flow-col flow-receiver">
            <div class="flow-header" style="color:var(--receiver-text)">Receiver</div>
            <div class="flow-step">&nbsp;</div>
            <div class="flow-step">Generate scalar <em>r</em><br>b=0: B&nbsp;=&nbsp;rG<br>b=1: B&nbsp;=&nbsp;A+rG</div>
            <div class="flow-step">&nbsp;</div>
            <div class="flow-step">k<sub>b</sub>&nbsp;=&nbsp;H(r·A)<br>Decrypt M<sub>b</sub></div>
          </div>
        </div>

        <p><strong>Why it works:</strong> the trick is that scalar multiplication
           <em>commutes</em> — a·(r·G) and r·(a·G) are the same point, so the two
           parties reach one shared secret by different routes.</p>
        <ul>
          <li><strong>If b=0:</strong> the receiver sends B&nbsp;=&nbsp;rG. The sender
              computes a·B&nbsp;=&nbsp;a·(rG)&nbsp;=&nbsp;<strong>arG</strong>. The receiver
              computes r·A&nbsp;=&nbsp;r·(aG)&nbsp;=&nbsp;<strong>arG</strong>. Same point →
              k<sub>0</sub>&nbsp;=&nbsp;H(arG) matches, so M<sub>0</sub> unlocks. ✅</li>
          <li><strong>If b=1</strong> (the tricky one): the receiver sends B&nbsp;=&nbsp;A+rG —
              it has A <em>folded in</em>. The sender first <em>peels A back off</em>:
              B−A&nbsp;=&nbsp;(A+rG)−A&nbsp;=&nbsp;rG, then multiplies by a to get
              a·(B−A)&nbsp;=&nbsp;<strong>arG</strong> — the very same shared point the
              receiver reaches via r·A. So k<sub>1</sub>&nbsp;=&nbsp;H(arG) matches and
              M<sub>1</sub> unlocks. ✅ The subtraction determines which of the sender's two keys
              matches the receiver's derived key.</li>
          <li><strong>Why the sender stays blind:</strong> B&nbsp;=&nbsp;rG (b=0) and
              B&nbsp;=&nbsp;A+rG (b=1) are ${gloss('perfectly indistinguishable', 'A fresh uniform r makes each choice produce the same point distribution. The point gives the sender no additional evidence about the choice. For a choice drawn uniformly from n options, the best guess based on this point succeeds with probability 1/n (Chou–Orlandi, Lemma 1).')}
              — no computational assumption required, so long as A really is a
              prime-order point (see the subgroup caveat in the README).
              Try to break it yourself in the game below (Section&nbsp;C2).</li>
        </ul>

        <p class="note"><strong>Simplification in this demo.</strong> The sender hashes a·B for k<sub>0</sub> and a·(B−A) for k<sub>1</sub>.
           The receiver hashes r·A. Each key uses only its corresponding point. Chou-Orlandi instead salt the
           hash with the transcript: H is typed
           (G&nbsp;×&nbsp;G)&nbsp;×&nbsp;G&nbsp;→&nbsp;{0,1}<sup>κ</sup>, and both sides
           feed it the public keys, so k<sub>j</sub>&nbsp;=&nbsp;H<sub>(A,B)</sub>(a·B&nbsp;−&nbsp;j·aA)
           and k<sub>R</sub>&nbsp;=&nbsp;H<sub>(A,B)</sub>(r·A). That salt keeps the
           random oracle local to this session. Without it a man-in-the-middle can pass
           A through, hand the sender B′&nbsp;=&nbsp;A+B, and rotate the ciphertexts so
           the receiver unlocks the <em>wrong</em> message. Real deployments bind the
           transcript; the demo drops it to keep the hex short.</p>
      </div>

      <div class="subsection">
        <h3>B2. Live OT Demo</h3>

        <!-- Live progress stepper (decorative for AT — narration handled by #sr-status) -->
        <ol class="ot-steps" aria-hidden="true">
          <li class="ot-step" data-step="1"><span class="ot-step-num">1</span> Sender setup</li>
          <li class="ot-step" data-step="2"><span class="ot-step-num">2</span> Receiver choice</li>
          <li class="ot-step" data-step="3"><span class="ot-step-num">3</span> Encrypt</li>
          <li class="ot-step" data-step="4"><span class="ot-step-num">4</span> Decrypt</li>
        </ol>

        <p id="demo-status" class="demo-status" aria-hidden="true">
          Press <strong>Initialize Sender</strong> to begin the protocol.
        </p>

        <p id="demo-error" class="demo-error" role="alert" hidden></p>

        <p id="demo-role-boundary" class="note">This walkthrough shows both roles to you. The receiver keeps its choice bit private and sends only B to the sender. The key-match colors are learner annotations that use both roles’ values.</p>

        <div class="ot-demo">
          <!-- Sender panel -->
          <div class="demo-sender">
            <div class="panel-label sender">Sender</div>

            <label for="m0-input">Message M<sub>0</sub></label>
            <textarea id="m0-input" rows="2" maxlength="2000" required>The treasure is buried under the oak tree</textarea>

            <label for="m1-input">Message M<sub>1</sub></label>
            <textarea id="m1-input" rows="2" maxlength="2000" required>Meet at the old lighthouse at midnight</textarea>

            <button id="btn-sender-init" class="btn btn-sender" type="button">Initialize Sender</button>

            <div id="sender-output"></div>
          </div>

          <!-- Channel -->
          <div class="demo-channel" id="demo-channel" role="group" aria-label="Protocol messages exchanged between sender and receiver"></div>

          <!-- Receiver panel -->
          <div class="demo-receiver">
            <div class="panel-label receiver">Receiver</div>

            <fieldset class="radio-group" aria-labelledby="choice-legend">
              <legend id="choice-legend" class="sr-only">Select which message to receive</legend>
              <div class="fake-legend" aria-hidden="true">Choice bit <em>b</em></div>
              <label for="choice-0"><input type="radio" id="choice-0" name="choice" value="0" checked> I want M<sub>0</sub></label>
              <label for="choice-1"><input type="radio" id="choice-1" name="choice" value="1"> I want M<sub>1</sub></label>
            </fieldset>

            <button id="btn-receiver-choose" class="btn btn-receiver" type="button" disabled>Make Selection</button>

            <div id="receiver-output"></div>
          </div>
        </div>

        <!-- Concise, screen-reader-only narration of each protocol step.
             Keeps AT users from having raw hex read out character by character. -->
        <div id="sr-status" class="sr-only" role="status" aria-live="polite"></div>

        <!-- Key reconciliation: the two independent routes to the shared point -->
        <div id="key-reconcile" class="key-reconcile" hidden></div>

        <!-- Privacy audit -->
        <div id="privacy-audit" hidden>
          <h3>Privacy Audit</h3>
          <div id="sender-sees" class="note" style="margin-bottom:0.75rem"></div>
          <div class="audit-grid">
            <!-- The subgroup translation argument concerns the transmitted receiver point.
                 Unchosen-message privacy depends on the cryptographic assumptions. -->
            <div class="audit-box">
              <div class="audit-question">Choice privacy in the subgroup model:</div>
              <div class="audit-answer">For a sender point in the prime-order subgroup and an independent uniform <em>r</em>, B&nbsp;=&nbsp;rG and B&nbsp;=&nbsp;A+rG are <strong>perfectly indistinguishable</strong>: either choice gives exactly the same point distribution. A sender with prior information about the choice can still use that information.</div>
            </div>
            <div class="audit-box">
              <div class="audit-question">Unchosen-message privacy in the model:</div>
              <div class="audit-answer">The receiver sees the unchosen message’s UTF-8 byte length. This execution checks authenticated decryption rejection, not a complete security proof. Genç, Iovino and Rial identify a gap in the original CDH-only UC proof and repair the proof in a stronger gap-style setting alongside the hash and encryption assumptions.</div>
            </div>
          </div>
        </div>

      </div>
    </div>
  </section>`;
}

// ── Section C ────────────────────────────────────────────────────────

function sectionC(): string {
  return `
  <section id="section-c" class="section" tabindex="-1" aria-labelledby="heading-c">
    <div class="container">
      <h2 id="heading-c">C. OT Correctness &amp; Security</h2>

      <div class="subsection">
        <h3>C1. Correctness Check</h3>
        <p>Run the full OT protocol for both choices and verify that each produces
           the correct plaintext.</p>
        <button id="btn-correctness" class="btn" type="button">Verify Correctness</button>
        <div id="correctness-results" aria-live="polite"></div>
      </div>

      <div class="subsection">
        <h3>C2. Choice-Hiding Visualizer</h3>
        <p>Each round shows three Edwards25519 points. Two have the form r·G
           and one has the form A&nbsp;+&nbsp;r·G (the b=1 case), with a fresh independent
           uniform r for each slot. Equal point values can appear in different slots.
           Try to identify the slot generated by the shifted rule in a
           <strong>10-round match</strong>. The dashed line is the expected
           one-in-three hit rate, and a short match can finish above or below it by chance.
           For an A in the prime-order subgroup, adding A permutes the subgroup.
           That gives r·G and A&nbsp;+&nbsp;r·G identical distributions. Under these
           conditions, the received point alone reveals no information about the choice.</p>

        <!-- Running tally across the 10-round match -->
        <div class="ddh-scoreboard" role="group" aria-label="Choice-hiding match scoreboard">
          <div class="ddh-score-stat">
            <span class="ddh-score-num" id="ddh-round">0</span>
            <span class="ddh-score-cap">of 10 rounds</span>
          </div>
          <div class="ddh-score-stat">
            <span class="ddh-score-num" id="ddh-hits">0</span>
            <span class="ddh-score-cap">correct</span>
          </div>
          <div class="ddh-score-stat">
            <span class="ddh-score-num" id="ddh-acc">—</span>
            <span class="ddh-score-cap">your accuracy vs 33% baseline</span>
          </div>
        </div>
        <div class="ddh-bar" role="img" aria-hidden="true">
          <div class="ddh-bar-baseline"></div>
          <div class="ddh-bar-fill" id="ddh-bar-fill"></div>
        </div>

        <div class="ddh-controls">
          <button id="btn-ddh" class="btn" type="button">Deal a round</button>
          <button id="btn-ddh-auto" class="btn" type="button">Let the computer guess 1000×</button>
          <button id="btn-ddh-reset" class="btn" type="button" hidden>Reset match</button>
        </div>
        <div id="ddh-results"></div>
        <div id="ddh-auto" class="ddh-auto" aria-live="polite"></div>
      </div>

      <div class="subsection">
        <h3>C3. The Proof Boundary</h3>
        <p>The original protocol paper gave a CDH-based argument in the random-oracle
           model, but the later proof review found that CDH alone did not support its
           claimed UC proof and supplied a repair in a stronger gap-style setting.
           Losing the relevant Diffie–Hellman hardness threatens the confidentiality of
           the sender’s messages. With a sender point in the prime-order subgroup and a fresh uniform
           receiver scalar, both choices give the same distribution for the point the
           receiver sends. This argument covers that protocol message. The surrounding
           implementation still needs group validation, authenticated encryption with a
           unique IV under each key, and side-channel review. The ordinary transfer uses
           locally generated subgroup points. Its point decoder checks the encoding and
           curve membership. The ordinary transfer does not perform a separate subgroup
           membership check or reject the identity. A real protocol needs checks
           appropriate to its group and interface. X25519 is a separate interface.
           This Edwards25519 adaptation is classical.</p>
        <p class="warning-note">Quantum computers already exist. Fault tolerance limits errors. Q-Day for this transfer would also require the capacity and speed to compromise the public-key system it uses in practice. Post-quantum OT exists under lattice-based (LWE) or
           code-based assumptions, but it is not yet standardized and involves
           significantly larger parameters.</p>
      </div>
    </div>
  </section>`;
}

// ── Section D ────────────────────────────────────────────────────────

function sectionD(): string {
  return `
  <section id="section-d" class="section" tabindex="-1" aria-labelledby="heading-d">
    <div class="container">
      <h2 id="heading-d">D. OT in the MPC Ecosystem</h2>

      <div class="subsection">
        <h3>D1. OT Extension (IKNP 2003)</h3>
        <p>Base OT on elliptic curves requires public-key work for every transfer,
           while MPC protocols for practical functions need many OTs. OT extension
           (<a href="https://iacr.org/archive/crypto2003/27290145/27290145.pdf#page=8">Ishai, Kilian, Nissim and Petrank, §3 and Figure 1</a>)
           uses k base OTs and symmetric operations for m transfers, with m much larger than k.
           In this exercise, each receiver choice selects one of the sender’s two messages.
           The exercise uses 128 base OTs, then measures the selected number of extended transfers.</p>
        <p>The experiment below measures this browser and projects the base-OT
           alternative from that measured rate; it does not assume a timing.</p>
        ${extensionPanel()}
      </div>

      <div class="subsection">
        <h3>D2. Real MPC Systems Using OT</h3>
        <ul>
          <li><strong>MASCOT / SPDZ-style MPC:</strong> MASCOT uses OT-based
              preprocessing to generate authenticated multiplication material for
              a SPDZ-style online phase; OT is one preprocessing route, not a
              property of every protocol called SPDZ.</li>
          <li><strong>EMP-toolkit (Wang et al.):</strong> open-source MPC library
              with concrete base-OT and IKNP-style extension implementations.</li>
          <li><strong>PSI (Private Set Intersection):</strong> high-performance PSI
              research includes OT-extension constructions. Google's published ad
              conversion deployment used Diffie–Hellman double masking, while
              Meta's published PSI work includes private password lookup; those
              deployments illustrate PSI applications, not deployment of this
              exact IKNP construction.</li>
          <li><strong>Prio3 / VDAF:</strong> aggregate telemetry uses secret sharing
              and MPC with a related privacy goal, but it is not an OT protocol.</li>
        </ul>
      </div>

      <div class="subsection">
        <h3>D3. Connection to This Portfolio</h3>
        <div class="xref-map">
          <a class="xref-item" href="https://systemslibrarian.github.io/crypto-lab-silent-tally/" target="_blank" rel="noopener">
            <strong>silent-tally</strong>
            Shamir MPC — threshold secret sharing, additively homomorphic, no OT needed for simple sums
          </a>
          <a class="xref-item" href="https://systemslibrarian.github.io/crypto-lab-oblivious-shelf/" target="_blank" rel="noopener">
            <strong>oblivious-shelf</strong>
            IT-PIR — XOR secret sharing, conceptually related to OT
          </a>
          <a class="xref-item" href="https://systemslibrarian.github.io/crypto-lab-frost-threshold/" target="_blank" rel="noopener">
            <strong>frost-threshold</strong>
            FROST — threshold signing, different MPC paradigm
          </a>
          <div class="xref-item current">
            <strong>ot-gate (this demo)</strong>
            A building block for general-purpose MPC
          </div>
        </div>
        <p>OT can build secure protocols for arbitrary circuits, including in two-party computation.
           With private channels and a suitable honest majority, information-theoretic protocols can
           evaluate general circuits using secret sharing, as in
           <a href="https://www.math.ias.edu/~avi/PUBLICATIONS/MYPAPERS/GBW88/GBW88.pdf">Ben-Or, Goldwasser and Wigderson (1988)</a>.</p>
      </div>
    </div>
  </section>`;
}

// ═══════════════════════════════════════════════════════════════════════
//  Demo interaction (Section B2)
// ═══════════════════════════════════════════════════════════════════════

let currentSender: SenderState | null = null;

function setDemoInputsDisabled(disabled: boolean): void {
  for (const id of ['m0-input', 'm1-input', 'choice-0', 'choice-1']) {
    const control = document.getElementById(id) as HTMLInputElement | HTMLTextAreaElement;
    control.disabled = disabled;
  }
}

// Push a short, human-readable sentence to the screen-reader status region.
// Hex values are visual reference only and are kept out of AT narration.
function announce(msg: string): void {
  $('#sr-status').textContent = msg;
}

// Update the visible status line AND the screen-reader live region together.
// `spoken` lets the live region carry a fuller sentence than the visible line.
function narrate(msg: string, done = false, spoken = msg): void {
  const status = $('#demo-status');
  status.textContent = msg;
  status.classList.toggle('complete', done);
  announce(spoken);
}

// Drive the visual progress stepper. `active` is the in-flight step (0 = none),
// `done` marks every step up to and including that number as complete.
function setSteps(active: number, done: number): void {
  document.querySelectorAll<HTMLElement>('.ot-step').forEach((el) => {
    const n = Number(el.dataset.step);
    const isDone = n <= done;
    el.classList.toggle('done', isDone);
    el.classList.toggle('active', n === active);
    const num = el.querySelector('.ot-step-num');
    if (num) num.textContent = isDone ? '✓' : String(n);
  });
}

// Glow the panel whose turn it is, so the eye follows the protocol.
function highlightPanel(which: 'sender' | 'receiver' | null): void {
  document.querySelector('.demo-sender')?.classList.toggle('is-active', which === 'sender');
  document.querySelector('.demo-receiver')?.classList.toggle('is-active', which === 'receiver');
}

// A first-use micro-definition. Renders the term with a dotted underline and an
// inline aside gloss that is available to sighted users (title + visible ⓘ) and
// to screen readers (the gloss text is real DOM text, not color-only).
function gloss(term: string, def: string): string {
  return `<span class="gloss"><span class="gloss-term">${term}</span><span class="gloss-def"> — ${def}</span></span>`;
}

// A small colored token ("chip") that visually links a named value (A, B, k₀…)
// across panels. The name is real text (never color alone) so it stays
// accessible; the color is a redundant cue. `kind` maps to a CSS class.
function chip(name: string, kind: string): string {
  return `<span class="cl-chip cl-chip-${kind}">${name}</span>`;
}

// A labelled hex value with a copy button. `display` shows a shortened form
// while the full value is what actually gets copied.
function hexBlock(
  label: string,
  value: string,
  opts: { private?: boolean; display?: string; ariaLabel?: string } = {},
): string {
  const labelCls = opts.private ? 'hex-label private' : 'hex-label';
  const shown = opts.display ?? value;
  // A label that carries markup must bring its own plain text. Deriving one by
  // stripping tags needs a sanitizer, and a single-pass tag strip is never a
  // complete one. `src/main.label.test.ts` fails any marked-up label that
  // arrives here without `ariaLabel`.
  const ariaLabel = opts.ariaLabel ?? label;
  return `
    <div class="hex-block">
      <div class="hex-block-head">
        <span class="${labelCls}">${label}</span>
        <button class="copy-btn" type="button" data-copy="${value}" aria-label="Copy ${ariaLabel} value">Copy</button>
      </div>
      <span class="hex-value" aria-hidden="true">${shown}</span>
      <span class="copy-status" role="status"></span>
    </div>`;
}

// One delegated handler for every copy button, current or future.
function setupCopyButtons(): void {
  const pending = new WeakSet<HTMLButtonElement>();
  $('#app').addEventListener('click', async (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('.copy-btn');
    if (!btn || pending.has(btn)) return;
    const status = btn.closest('.hex-block')?.querySelector('.copy-status');
    if (!status) return;
    const clipboard = navigator.clipboard;
    if (!clipboard) {
      status.textContent = 'Clipboard access is unavailable in this browser context.';
      return;
    }
    pending.add(btn);
    status.textContent = 'Copying…';
    try {
      await clipboard.writeText(btn.dataset.copy ?? '');
      status.textContent = 'Copied.';
    } catch {
      status.textContent = 'Copy failed. Check your clipboard permissions and try again.';
    } finally {
      pending.delete(btn);
    }
  });
}

// A short, glanceable hex fragment (first 10 chars) used inside chips/tokens so
// the learner can eyeball "same vs different" without a wall of hex.
function frag(hex: string): string {
  return hex.slice(0, 10) + '…';
}

// Render the "why the keys line up" reconciliation panel. Shows the two
// independent routes to the shared point arG (receiver via r·A, sender via a·B
// or a·(B−A)), highlights that they land on the SAME point in green, and shows
// the sender's OTHER key landing elsewhere (broken/red link). All values come
// from reconcileKeys(), which does the real curve math — nothing is faked.
function renderReconcile(rec: ReturnType<typeof reconcileKeys>): void {
  const panel = $('#key-reconcile');
  const matchCls = rec.sharedMatches ? 'match' : 'nomatch';
  const bStep =
    rec.b === 0
      ? 'B = rG, so a·B = a·(rG) = arG.'
      : 'B = A + rG. The sender peels A off first: B − A = rG, then a·(B − A) = arG.';

  panel.hidden = false;
  panel.innerHTML = `
    <h3>Why the two keys line up</h3>
    <p class="reconcile-intro">
      The receiver (with secret <em>r</em>) and the sender (with secret <em>a</em>)
      never share a scalar — yet both compute the <strong>same</strong> secret point.
      Watch the two routes meet. You chose <strong>b = ${rec.b}</strong>, so ${bStep}
    </p>
    <div class="reconcile-grid" role="img"
         aria-label="Receiver computes r times A and sender computes ${rec.senderPointExpr}; both reduce to the same point a r G, so the derived keys are identical.">
      <div class="reconcile-lane receiver-lane">
        <div class="reconcile-party">${chip('Receiver', 'receiver')} knows <em>r</em></div>
        <div class="reconcile-op">r · A</div>
        <div class="reconcile-frag" aria-hidden="true">${frag(rec.receiverPointHex)}</div>
      </div>
      <div class="reconcile-lane sender-lane">
        <div class="reconcile-party">${chip('Sender', 'sender')} knows <em>a</em></div>
        <div class="reconcile-op">${rec.senderPointExpr}</div>
        <div class="reconcile-frag" aria-hidden="true">${frag(rec.senderPointHex)}</div>
      </div>
      <div class="reconcile-meet ${matchCls}">
        <div class="reconcile-meet-arrow" aria-hidden="true">↘&nbsp;&nbsp;↙</div>
        <div class="reconcile-shared">
          <span class="reconcile-badge">${rec.sharedMatches ? '✓ same point' : '✗ mismatch'}</span>
          <span class="reconcile-shared-label">arG</span>
          <span class="reconcile-frag" aria-hidden="true">${frag(rec.sharedPointHex)}</span>
        </div>
      </div>
    </div>
    <div class="reconcile-keys">
      <div class="reconcile-key key-ok">
        ${chip('k' + (rec.b === 0 ? '₀' : '₁'), 'key-match')}
        H(arG) = <span class="reconcile-frag" aria-hidden="true">${frag(rec.chosenKeyHex)}</span>
        <span class="reconcile-note">— the working key. Receiver's k<sub>b</sub> equals this exactly.</span>
      </div>
      <div class="reconcile-key key-bad">
        ${chip('k' + (rec.b === 0 ? '₁' : '₀'), 'key-nomatch')}
        <span class="reconcile-frag" aria-hidden="true">${frag(rec.otherKeyHex)}</span>
        <span class="reconcile-note">— the sender's OTHER key. The demonstrated receiver derives only the chosen key. Different points alone do not establish secrecy. See the <a href="#privacy-audit">Privacy Audit</a> for the assumptions behind access to the unchosen plaintext.</span>
      </div>
    </div>`;

}

function addChannelMsg(label: string, hex: string): void {
  const ch = $('#demo-channel');
  const div = document.createElement('div');
  div.className = 'channel-msg';
  // Payload hex is decorative for AT; the direction label carries the meaning.
  div.innerHTML = `<span class="direction">${label}</span><span class="payload" aria-hidden="true">${truncHex(hex, 48)}</span>`;
  ch.appendChild(div);
}

function showError(msg: string): void {
  const el = $('#demo-error');
  el.textContent = msg;
  el.hidden = false;
}

function clearError(): void {
  const el = $('#demo-error');
  el.textContent = '';
  el.hidden = true;
  for (const id of ['m0-input', 'm1-input']) {
    const input = document.getElementById(id)!;
    input.removeAttribute('aria-invalid');
    input.removeAttribute('aria-describedby');
  }
}

// Validate both messages are present. On failure, flags the field, shows an
// alert, and returns the offending textarea so the caller can focus it.
function validateMessages(): {
  ok: boolean;
  m0: string;
  m1: string;
  focus?: HTMLTextAreaElement;
} {
  const m0El = document.getElementById('m0-input') as HTMLTextAreaElement;
  const m1El = document.getElementById('m1-input') as HTMLTextAreaElement;
  const m0 = m0El.value;
  const m1 = m1El.value;
  clearError();

  if (m0.trim() === '') {
    m0El.setAttribute('aria-invalid', 'true');
    m0El.setAttribute('aria-describedby', 'demo-error');
    showError('Message M₀ can’t be empty — enter some text for the sender’s first message.');
    return { ok: false, m0, m1, focus: m0El };
  }
  if (m1.trim() === '') {
    m1El.setAttribute('aria-invalid', 'true');
    m1El.setAttribute('aria-describedby', 'demo-error');
    showError('Message M₁ can’t be empty — enter some text for the sender’s second message.');
    return { ok: false, m0, m1, focus: m1El };
  }
  return { ok: true, m0, m1 };
}

// Common recovery path if any crypto/DOM step throws mid-protocol.
function handleDemoError(
  err: unknown,
  senderBtn: HTMLButtonElement,
  receiverBtn: HTMLButtonElement,
): void {
  console.error('OT demo error:', err);
  setSteps(0, 0);
  highlightPanel(null);
  showError('Something went wrong running the protocol in your browser. Press “Reset & Re-initialize” and try again.');
  narrate('The protocol hit an error and stopped. Press the reset button to start over.');
  senderBtn.textContent = 'Reset & Re-initialize';
  senderBtn.disabled = false;
  if (document.activeElement === receiverBtn) senderBtn.focus();
  receiverBtn.disabled = true;
  setDemoInputsDisabled(false);
}

async function onSenderInit(): Promise<void> {
  const senderBtn = $('#btn-sender-init') as HTMLButtonElement;
  const receiverBtn = $('#btn-receiver-choose') as HTMLButtonElement;

  if (senderBtn.getAttribute('aria-disabled') === 'true') return;

  // Guard: both messages must be present before the sender can commit them.
  const valid = validateMessages();
  if (!valid.ok) {
    valid.focus?.focus();
    return;
  }

  // Keep the initiating control focused while initialization is in flight.
  senderBtn.setAttribute('aria-disabled', 'true');
  receiverBtn.disabled = true;
  receiverBtn.removeAttribute('aria-disabled');
  setDemoInputsDisabled(true);

  // Reset state
  currentSender = null;
  $('#demo-channel').innerHTML = '';
  $('#sender-output').innerHTML = '';
  $('#receiver-output').innerHTML = '';
  $('#privacy-audit').hidden = true;
  const kr = $('#key-reconcile');
  kr.hidden = true;
  kr.innerHTML = '';
  senderBtn.textContent = 'Initialize Sender';

  try {
    setSteps(1, 0);
    highlightPanel('sender');
    narrate('Step 1 — the sender is generating a private scalar a and the public point A = aG…');

    await delay(150);

    const sender = senderInit();
    currentSender = sender;

    // Display sender output
    $('#sender-output').innerHTML =
      hexBlock('a — sender private scalar (never transmitted)', bigintToHex(sender.a), {
        private: true,
      }) + hexBlock('A = aG (sent to receiver)', sender.AHex);

    await delay(100);
    addChannelMsg('A → Receiver', sender.AHex);

    setSteps(2, 1);
    highlightPanel('receiver');
    narrate('Sender ready. Now pick which message you want (b = 0 or b = 1) and press “Make Selection”.');

    receiverBtn.disabled = false;
    setDemoInputsDisabled(false);
  } catch (err) {
    handleDemoError(err, senderBtn, receiverBtn);
  } finally {
    senderBtn.removeAttribute('aria-disabled');
  }
}

async function onReceiverChoose(): Promise<void> {
  if (!currentSender) return;

  const senderBtn = $('#btn-sender-init') as HTMLButtonElement;
  const receiverBtn = $('#btn-receiver-choose') as HTMLButtonElement;

  if (receiverBtn.disabled || receiverBtn.getAttribute('aria-disabled') === 'true') return;

  // Messages can be edited after init — re-validate before encrypting.
  const valid = validateMessages();
  if (!valid.ok) {
    valid.focus?.focus();
    return;
  }

  // The completed selection is one-shot. Leave focus on its control until
  // the learner moves on or starts a new sender setup.
  senderBtn.disabled = true;
  receiverBtn.setAttribute('aria-disabled', 'true');
  // Keep the displayed messages and choice bound to the evidence this run
  // produces. A reset clears the evidence before these controls unlock again.
  setDemoInputsDisabled(true);

  const choiceEl = document.querySelector<HTMLInputElement>('input[name="choice"]:checked');
  const b = (choiceEl ? Number(choiceEl.value) : 0) as 0 | 1;

  try {
    // ── Step 2 — receiver computes B ─────────────────────────────────
    setSteps(2, 1);
    highlightPanel('receiver');
    narrate(`Step 2 — the receiver picks b = ${b}, generates scalar r, and computes B…`);

    const receiver = receiverChoose(currentSender.ABytes, b);
    // Display receiver output
    $('#receiver-output').innerHTML =
      `<p class="note" id="receiver-private-choice">Receiver’s private choice: b = ${b}. The channel carries B.</p>` +
      hexBlock('r — receiver private scalar (never transmitted)', bigintToHex(receiver.r), {
        private: true,
      }) + hexBlock('B (sent to sender)', receiver.BHex);

    await delay(250);
    addChannelMsg('B → Sender', receiver.BHex);

    // ── Step 3 — sender encrypts both messages ───────────────────────
    setSteps(3, 2);
    highlightPanel('sender');
    narrate('Step 3 — the sender derives k₀ and k₁ and encrypts both messages…');
    await delay(350);

    const enc = await senderEncrypt(currentSender, receiver.BBytes, valid.m0, valid.m1);
    const e0Hex = bytesToHex(enc.e0.ciphertext);
    const e1Hex = bytesToHex(enc.e1.ciphertext);
    // Color-code the two keys by whether the receiver can reach them: the key
    // matching the receiver's choice b gets the green "match" chip (same color
    // used on the receiver's derived key below); the other gets the red chip.
    const k0Chip = b === 0 ? chip('k₀', 'key-match') : chip('k₀', 'key-nomatch');
    const k1Chip = b === 1 ? chip('k₁', 'key-match') : chip('k₁', 'key-nomatch');
    // Show sender keys and ciphertexts
    $('#sender-output').innerHTML +=
      hexBlock(`${k0Chip} k<sub>0</sub> = H(a·B)`, enc.k0Hex, { ariaLabel: 'k₀ k0 = H(a·B)' }) +
      hexBlock(`${k1Chip} k<sub>1</sub> = H(a·(B−A))`, enc.k1Hex, { ariaLabel: 'k₁ k1 = H(a·(B−A))' }) +
      `<p id="ot-gcm-byte-count" class="note">The copied sealed values contain ciphertext and a 16-byte authentication tag. Sealed lengths: ${enc.e0.ciphertext.length} and ${enc.e1.ciphertext.length} bytes. Each has a separate ${enc.e0.iv.length}-byte IV, omitted from these previews and copies.</p>` +
      hexBlock('E<sub>0</sub> (encrypted M<sub>0</sub>)', e0Hex, {
        display: truncHex(e0Hex, 64),
        ariaLabel: 'E0 (encrypted M0)',
      }) +
      hexBlock('E<sub>1</sub> (encrypted M<sub>1</sub>)', e1Hex, {
        display: truncHex(e1Hex, 64),
        ariaLabel: 'E1 (encrypted M1)',
      });

    const m0Bytes = new TextEncoder().encode(valid.m0).length;
    const m1Bytes = new TextEncoder().encode(valid.m1).length;
    addChannelMsg(
      `(E₀, E₁) → Receiver. Ciphertext previews, IVs omitted. Payloads: ${m0Bytes} and ${m1Bytes} UTF-8 bytes.`,
      truncHex(e0Hex, 20) + ' | ' + truncHex(e1Hex, 20),
    );

    // ── Step 4 — receiver decrypts the chosen ciphertext ─────────────
    setSteps(4, 3);
    highlightPanel('receiver');
    narrate('Step 4 — the receiver derives k_b = H(r·A) and decrypts the chosen message…');
    await delay(350);

    const chosen = b === 0 ? enc.e0 : enc.e1;
    const unchosen = b === 0 ? enc.e1 : enc.e0;

    const decrypted = await receiverDecrypt(receiver.keyBytes, chosen);
    const otherResult = await tryDecrypt(receiver.keyBytes, unchosen);
    const expected = b === 0 ? valid.m0 : valid.m1;
    if (decrypted !== expected || otherResult !== null) {
      const result = decrypted !== expected
        ? 'Chosen plaintext did not match the message selected for this run.'
        : 'Unchosen ciphertext unexpectedly opened with the receiver key.';
      showError(`${result} Press “Reset & Re-initialize” to try again.`);
      setSteps(0, 3);
      highlightPanel(null);
      narrate('Transfer check failed. Reset to run a fresh transfer.');
      senderBtn.textContent = 'Reset & Re-initialize';
      senderBtn.disabled = false;
      if (document.activeElement === receiverBtn) senderBtn.focus();
      return;
    }

    const rec = reconcileKeys(
      currentSender.a,
      receiver.r,
      currentSender.ABytes,
      receiver.BBytes,
      b,
    );
    if (!rec.sharedMatches || rec.chosenKeyHex !== receiver.keyHex) {
      throw new Error('The sender and receiver key calculations did not reconcile.');
    }

    $('#receiver-output').innerHTML +=
      hexBlock(
        `${chip('k' + (b === 0 ? '₀' : '₁'), 'key-match')} k<sub>b</sub> = H(r·A) — matches the sender's k<sub>${b}</sub> (same green chip)`,
        receiver.keyHex,
        { ariaLabel: `k${b === 0 ? '₀' : '₁'} kb = H(r·A) — matches the sender's k${b} (same green chip)` },
      ) +
      `<div class="decrypted-msg">
        <span aria-hidden="true">✅ </span><strong>Decrypted M<sub>${b}</sub>:</strong> <span class="recovered-text"></span>
      </div>
      <div class="redacted-container" role="img" aria-label="Unchosen ciphertext rejected under the receiver key in this run">
        <div class="redacted-content" aria-hidden="true">${bytesToHex(unchosen.ciphertext)}</div>
        <div class="redacted-label"><span aria-hidden="true">🔒 </span>Unchosen ciphertext rejected in this run</div>
      </div>`;

    // Keep the authenticated text out of the HTML parser, which drops U+0000.
    $('#receiver-output .recovered-text').textContent = decrypted;

    // ── Done ─────────────────────────────────────────────────────────
    setSteps(0, 4);
    highlightPanel(null);
    // Key reconciliation — show the two independent routes meeting at arG.
    renderReconcile(rec);

    // Privacy audit
    const audit = $('#privacy-audit');
    audit.hidden = false;
    $('#sender-sees').innerHTML =
      `Sender sees <code>B = ${truncHex(receiver.BHex, 32)}</code>. The point has the same distribution for both choices under the subgroup conditions below.`;

    // Re-enable sender button for reset, keep receiver disabled until next init
    senderBtn.textContent = 'Reset & Re-initialize';
    senderBtn.disabled = false;
    const passed = `Transfer checks passed for this run — the receiver read M${b}. Opening the other ciphertext with the receiver key failed. Both routes derived the same chosen key.`;
    // One final announcement: the recovered choice first, then the key
    // reconciliation the panel above shows, so it is the last thing narrated.
    narrate(
      passed,
      true,
      `${passed} Key reconciliation: the receiver's r times A and the sender's ${rec.senderPointExpr} both reduce to the same point a r G, so their keys match. The sender's other key lands elsewhere.`,
    );
  } catch (err) {
    handleDemoError(err, senderBtn, receiverBtn);
  }
}

// ═══════════════════════════════════════════════════════════════════════
//  Section C1 — Correctness check
// ═══════════════════════════════════════════════════════════════════════

function correctnessRow(
  b: 0 | 1,
  expected: string,
  decrypted: string,
  otherFailed: boolean,
): string {
  const decryptOk = decrypted === expected;
  const ok = decryptOk && otherFailed;
  return `
    <div class="result-row ${ok ? 'pass' : 'fail'}">
      <span class="result-icon" aria-hidden="true">${ok ? '✅' : '❌'}</span>
      <div>
        <div class="result-head"><strong>Choice b=${b}</strong> — receiver decrypted "<code>${escapeHtml(decrypted)}</code>"</div>
        <ul class="result-checks">
          <li class="${decryptOk ? 'ok' : 'bad'}">${decryptOk ? 'Chosen message M' + b + ' decrypted correctly' : 'Decryption did not match M' + b}</li>
          <li class="${otherFailed ? 'ok' : 'bad'}">${otherFailed ? 'Unchosen ciphertext rejected under the receiver key' : 'Unchosen message was unexpectedly decryptable'}</li>
        </ul>
      </div>
    </div>`;
}

async function onCorrectnessCheck(): Promise<void> {
  const btn = $('#btn-correctness') as HTMLButtonElement;
  const out = $('#correctness-results');
  if (btn.getAttribute('aria-busy') === 'true') return;
  btn.setAttribute('aria-busy', 'true');
  btn.setAttribute('aria-disabled', 'true');
  out.innerHTML =
    '<p class="check-status"><span class="spinner" aria-hidden="true"></span> Running the full protocol for b=0 and b=1…</p>';

  const m0 = 'Correctness test message ZERO';
  const m1 = 'Correctness test message ONE';

  try {
    const r0 = await runFullOT(m0, m1, 0);
    await delay(300);
    const r1 = await runFullOT(m0, m1, 1);

    const ok0 = r0.decrypted === m0 && r0.otherFailed;
    const ok1 = r1.decrypted === m1 && r1.otherFailed;
    const allOk = ok0 && ok1;

    out.innerHTML = `
      <div class="check-verdict ${allOk ? 'ok' : 'fail'}">
        <span class="result-icon" aria-hidden="true">${allOk ? '✅' : '❌'}</span>
        <span>${
          allOk
            ? 'All checks passed in these runs. Each chosen plaintext matched, and each unchosen ciphertext rejected the receiver key.'
            : 'A check failed — see the details below.'
        }</span>
      </div>
      <div class="correctness-results">
        ${correctnessRow(0, m0, r0.decrypted, r0.otherFailed)}
        ${correctnessRow(1, m1, r1.decrypted, r1.otherFailed)}
      </div>`;
  } catch (err) {
    console.error('Correctness check error:', err);
    out.innerHTML = `
      <div class="check-verdict fail">
        <span class="result-icon" aria-hidden="true">❌</span>
        <span>The correctness check couldn’t run in your browser. Please try again.</span>
      </div>`;
  } finally {
    btn.removeAttribute('aria-busy');
    btn.removeAttribute('aria-disabled');
  }
}

// ═══════════════════════════════════════════════════════════════════════
//  Section C2 — DDH visualizer
// ═══════════════════════════════════════════════════════════════════════

// A match tracks up to 10 rounds against the expected 1-in-3 baseline.
const DDH_MATCH_LEN = 10;
let ddhAnswer: number | null = null; // A+r·G index of the CURRENT round, or null
let ddhRound = 0; // rounds played so far this match
let ddhHits = 0; // correct guesses so far this match
let ddhAutoTimer: number | undefined;

// Refresh the scoreboard + bar from the current tally.
function updateDDHScore(): void {
  $('#ddh-round').textContent = String(ddhRound);
  $('#ddh-hits').textContent = String(ddhHits);
  const accEl = $('#ddh-acc');
  const fill = $('#ddh-bar-fill');
  if (ddhRound === 0) {
    accEl.textContent = '—';
    fill.style.width = '0%';
    return;
  }
  const pct = (ddhHits / ddhRound) * 100;
  accEl.textContent = `${pct.toFixed(0)}%`;
  fill.style.width = `${Math.min(100, pct)}%`;
}

function resetDDHMatch(): void {
  window.clearTimeout(ddhAutoTimer);
  ddhAutoTimer = undefined;
  ($('#btn-ddh-auto') as HTMLButtonElement).disabled = false;
  ddhAnswer = null;
  ddhRound = 0;
  ddhHits = 0;
  updateDDHScore();
  $('#ddh-results').innerHTML = '';
  $('#ddh-auto').innerHTML = '';
  $('#btn-ddh').textContent = 'Deal a round';
  ($('#btn-ddh') as HTMLButtonElement).disabled = false;
  $('#btn-ddh-reset').hidden = true;
  announce('Match reset. Deal a round to start again.');
  $('#btn-ddh').focus();
}

function onDDHGenerate(): void {
  if (ddhRound >= DDH_MATCH_LEN) return; // match already complete
  const out = $('#ddh-results');
  const { points, b1Index, AHex } = generateDDHPoints();
  ddhAnswer = b1Index;

  announce(
    `Round ${ddhRound + 1} of ${DDH_MATCH_LEN}. Three Edwards25519 points: two are random r·G and one is A + r·G. ` +
      'Guess which slot used the shifted rule. All three samples have the same uniform distribution and their values can repeat.',
  );

  $('#btn-ddh').textContent = `Round ${ddhRound + 1} of ${DDH_MATCH_LEN}`;
  ($('#btn-ddh') as HTMLButtonElement).disabled = true; // re-enabled after guess

  out.innerHTML = `
    ${hexBlock("A (sender's public point for this round)", AHex)}
    <p class="ddh-prompt">Round <strong>${ddhRound + 1}</strong>: which slot used the <strong>A + r·G</strong> rule (the b=1 case)?</p>
    <div class="ddh-points" role="group" aria-label="Three sample slots. Guess which slot used the A plus r·G rule.">
      ${points
        .map(
          (p, i) => `
        <button class="ddh-point" type="button" data-index="${i}" aria-label="Guess that slot ${i + 1} used the A plus r·G rule">
          <span class="ddh-point-label">Point ${i + 1}</span>
          <span class="ddh-point-hex">${p}</span>
        </button>`,
        )
        .join('')}
    </div>
    <div id="ddh-feedback" class="ddh-feedback" role="status" aria-live="polite"></div>`;
  out.querySelector<HTMLButtonElement>('.ddh-point')?.focus();
}

function onDDHGuess(idx: number): void {
  if (ddhAnswer === null) return;
  const answer = ddhAnswer;
  ddhAnswer = null; // lock further guesses for this round
  const correct = idx === answer;

  ddhRound += 1;
  if (correct) ddhHits += 1;
  updateDDHScore();

  document.querySelectorAll<HTMLButtonElement>('.ddh-point').forEach((btn) => {
    const i = Number(btn.dataset.index);
    btn.disabled = true;
    btn.classList.add(i === answer ? 'is-b1' : 'is-random');
    if (i === idx && !correct) btn.classList.add('is-wrong');
    if (i === answer) {
      const label = btn.querySelector('.ddh-point-label');
      if (label) label.textContent = `Point ${i + 1} — A + r·G`;
    }
  });

  const matchDone = ddhRound >= DDH_MATCH_LEN;
  const pct = ((ddhHits / ddhRound) * 100).toFixed(0);

  const fb = $('#ddh-feedback');
  fb.className = 'ddh-feedback ' + (correct ? 'ok' : 'fail');
  const verdict = correct
    ? `<strong>Correct — Point ${answer + 1}</strong> was generated by the A + r·G rule.`
    : `<strong>Not quite — Point ${answer + 1}</strong> was generated by the A + r·G rule.`;
  const tally = matchDone
    ? ` Match over: <strong>${ddhHits}/${DDH_MATCH_LEN} = ${pct}%</strong>. Compare your score with the expected one-in-three hit rate. Chance can put a ten-round score on either side of the line.`
    : ` Running: <strong>${ddhHits}/${ddhRound} = ${pct}%</strong>. Deal the next round.`;
  fb.innerHTML = verdict + tally;

  if (matchDone) {
    $('#btn-ddh').textContent = 'Match complete';
    ($('#btn-ddh') as HTMLButtonElement).disabled = true;
  } else {
    $('#btn-ddh').textContent = 'Deal next round';
    ($('#btn-ddh') as HTMLButtonElement).disabled = false;
  }
  $('#btn-ddh-reset').hidden = false;

  announce(
    `${correct ? 'Correct' : 'Wrong'}. ${matchDone ? 'Match complete' : `Running score`}: ${ddhHits} of ${ddhRound}, ${pct} percent, versus a 33 percent baseline.`,
  );
  $(matchDone ? '#btn-ddh-reset' : '#btn-ddh').focus();
}

// Deal 1,000 rounds and measure the hit rate of independent random guesses.
function onDDHAuto(): void {
  const btn = $('#btn-ddh-auto') as HTMLButtonElement;
  const out = $('#ddh-auto');
  btn.disabled = true;
  out.innerHTML =
    '<p class="check-status"><span class="spinner" aria-hidden="true"></span> Running 1000 real challenges…</p>';

  // Defer so the spinner paints before the (fast but non-trivial) point math.
  ddhAutoTimer = window.setTimeout(() => {
    ddhAutoTimer = undefined;
    const N = 1000;
    const { hits, rate } = simulateDDHGuesses(N);
    const pct = (rate * 100).toFixed(1);
    out.innerHTML = `
      <div class="ddh-auto-result">
        <div class="ddh-auto-figure">
          <span class="ddh-auto-num">${pct}%</span>
          <span class="ddh-auto-cap">${hits} hits in ${N} real challenges</span>
        </div>
        <div class="ddh-auto-bar" role="img" aria-label="Computer hit rate ${pct} percent. Expected random-guess rate 33.3 percent.">
          <div class="ddh-auto-bar-baseline"></div>
          <div class="ddh-auto-bar-fill" style="width:${Math.min(100, rate * 100)}%"></div>
        </div>
        <p class="ddh-auto-note">The computer ignores the points and guesses at random, so its expected hit rate is <strong>33.3%</strong> even if a point could be recognized. The case for choice hiding comes from the math: adding A permutes the subgroup, so the two point distributions are equal when r is uniform.</p>
      </div>`;
    announce(`Computer guessed ${hits} of ${N} correctly, ${pct} percent. Expected random-guess rate: 33.3 percent.`);
    btn.disabled = false;
  }, 30);
}

// ═══════════════════════════════════════════════════════════════════════
//  Helpers
// ═══════════════════════════════════════════════════════════════════════

function escapeHtml(s: string): string {
  const div = document.createElement('div');
  div.textContent = s;
  return div.innerHTML;
}

// ═══════════════════════════════════════════════════════════════════════
//  Mount
// ═══════════════════════════════════════════════════════════════════════

function mount(): void {
  const app = $('#app');
  app.innerHTML =
    '<main id="lesson-content" tabindex="-1">' + header() + sectionA() + sectionB() + sectionC() + sectionD() + andosSection()
    + '<section id="challenge" class="section challenge-host" aria-label="Challenge"></section></main>';

  mountOtChallenge($('#challenge'));
  trackExhibitStrip();

  const activateLinkedPanel = (): void => {
    const alias = location.hash === '#student-adversary' || location.hash === '#attack-challenge';
    const sharedProgram = location.hash.startsWith('#share=');
    if (!alias && !sharedProgram && location.hash !== '#challenge') return;
    if (alias) history.replaceState(null, '', '#challenge');
    requestAnimationFrame(() => $('#challenge').scrollIntoView({ block: 'start' }));
  };
  activateLinkedPanel();
  window.addEventListener('hashchange', activateLinkedPanel);

  setupCopyButtons();
  setupAndos();
  setupExtension();

  // B2 demo events
  for (const id of ['m0-input', 'm1-input']) {
    const input = document.getElementById(id) as HTMLTextAreaElement;
    input.addEventListener('input', () => {
      if (input.getAttribute('aria-invalid') === 'true' && input.value.trim() !== '') clearError();
    });
  }
  $('#btn-sender-init').addEventListener('click', () => void onSenderInit());
  $('#btn-receiver-choose').addEventListener('click', () => void onReceiverChoose());

  // C1 correctness
  $('#btn-correctness').addEventListener('click', () => void onCorrectnessCheck());

  // C2 DDH
  updateDDHScore();
  $('#btn-ddh').addEventListener('click', onDDHGenerate);
  $('#btn-ddh-auto').addEventListener('click', onDDHAuto);
  $('#btn-ddh-reset').addEventListener('click', resetDDHMatch);
  $('#ddh-results').addEventListener('click', (e) => {
    const pt = (e.target as HTMLElement).closest<HTMLButtonElement>('.ddh-point');
    if (pt && !pt.disabled) onDDHGuess(Number(pt.dataset.index));
  });
}

mount();
