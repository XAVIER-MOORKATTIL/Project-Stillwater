import { VaultClient, createWorkerKdfDeriver, type ClientLedgerEvent, type VaultRecord } from './vaultClient.ts';

function getAppRoot(): HTMLElement {
  const el = document.getElementById('app');
  if (!el) {
    throw new Error('Missing #app container in public/index.html');
  }
  return el;
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function shortHash(hash: string | undefined): string {
  if (!hash) return '—';
  return hash.length > 14 ? `${hash.slice(0, 12)}…` : hash;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

const app = getAppRoot();
const worker = new Worker('/dist/kdf.worker.js', { type: 'module' });
const kdfDeriver = createWorkerKdfDeriver(worker);
const client = new VaultClient(localStorage, { kdfDeriver });

let activeLedgerId = 'stillwater-audit-log';
let verifiedChain: ClientLedgerEvent[] = [];
let displayedChain: ClientLedgerEvent[] = [];
let alarmTailSeq: number | null = null;
let glassVisible = true;

// ---- 1. Header & Session Auth Bar ----
const header = el('header', 'surface telemetry-bar');

const brandGroup = el('div', 'brand-group');
brandGroup.append(
  el('h1', 'brand-title', 'Project Stillwater'),
  el('p', 'brand-subtitle', 'Verifiable Glass Vault · Client-Side Zero-Knowledge')
);

// Session UI Container
const sessionUi = el('div', 'session-ui');

// Authenticated view
const authBadge = el('div', 'auth-badge is-hidden');
const authBadgeText = el('span', 'signed-in-as', '');
const signOutBtn = el('button', 'btn', 'Sign Out');
signOutBtn.type = 'button';
authBadge.append(authBadgeText, signOutBtn);

// Auth form
const authForm = el('form', 'inline-form');
const ownerGroup = el('div', 'field-group');
const ownerLabel = el('label', 'sr-only', 'Owner ID');
ownerLabel.htmlFor = 'auth-owner-input';
const ownerInput = el('input', 'input', '');
ownerInput.id = 'auth-owner-input';
ownerInput.type = 'text';
ownerInput.autocomplete = 'username';
ownerInput.placeholder = 'Owner ID';
ownerGroup.append(ownerLabel, ownerInput);

const passAuthGroup = el('div', 'field-group');
const authPassLabel = el('label', 'sr-only', 'Account Password');
authPassLabel.htmlFor = 'auth-password-input';
const authPassInput = el('input', 'input', '');
authPassInput.id = 'auth-password-input';
authPassInput.type = 'password';
authPassInput.autocomplete = 'current-password';
authPassInput.placeholder = 'Account Password (min 12 chars)';
passAuthGroup.append(authPassLabel, authPassInput);

const signInBtn = el('button', 'btn', 'Sign In');
signInBtn.type = 'submit';
const registerBtn = el('button', 'btn btn-primary', 'Create Account');
registerBtn.type = 'button';
authForm.append(ownerGroup, passAuthGroup, signInBtn, registerBtn);

const authNotice = el(
  'p',
  'note-line auth-notice',
  'Account password authenticates your server session only — keep it separate from your vault master passphrase.'
);

sessionUi.append(authBadge, authForm, authNotice);

const telemetryMetrics = el('div', 'telemetry-metrics');
const statusBadge = el('span', 'status-badge state-locked', 'LOCKED');
const workerReadout = el('span', 'telemetry-chip', 'Argon2id: Idle');
const pinReadout = el('span', 'telemetry-chip', 'Pinned Head: unpinned');
telemetryMetrics.append(statusBadge, workerReadout, pinReadout);

const telemetryControls = el('div', 'telemetry-controls');
const toggleGlassBtn = el('button', 'btn', 'Hide Wire Glass');
toggleGlassBtn.type = 'button';
const wipeBtn = el('button', 'btn btn-danger', 'Lock & Wipe RAM');
wipeBtn.type = 'button';
telemetryControls.append(toggleGlassBtn, wipeBtn);

header.append(brandGroup, sessionUi, telemetryMetrics, telemetryControls);


// ---- Layout Shell ----
const layout = el('div', 'workspace-layout');
const primaryCol = el('div', 'primary-column');

// ---- 2. Vault Workspace (Decrypt-and-Filter) ----
const vaultSection = el('section', 'surface');
const vaultHeader = el('div', 'panel-header');
vaultHeader.append(
  el('h2', 'panel-title', 'Vault Workspace'),
  el('p', 'panel-subtitle', 'AES-GCM envelopes unwrapped exclusively in browser RAM')
);

const vaultStack = el('div', 'section-stack');

const unlockForm = el('form', 'inline-form');
const vaultUsernameInput = el('input', 'sr-only');
vaultUsernameInput.type = 'text';
vaultUsernameInput.autocomplete = 'username';
vaultUsernameInput.tabIndex = -1;
vaultUsernameInput.setAttribute('aria-hidden', 'true');
unlockForm.append(vaultUsernameInput);
const passGroup = el('div', 'field-group');
const passLabel = el('label', 'field-label', 'Master Passphrase');
passLabel.htmlFor = 'passphrase-input';
const passInput = el('input', 'input');
passInput.id = 'passphrase-input';
passInput.type = 'password';
passInput.autocomplete = 'current-password';
passInput.placeholder = 'Cleared from input immediately on submit';
passGroup.append(passLabel, passInput);
const unlockBtn = el('button', 'btn btn-primary', 'Unlock Vault');
unlockBtn.type = 'submit';
unlockForm.append(passGroup, unlockBtn);

const vaultNotice = el('p', 'note-line', 'Vault is locked. Enter a passphrase to fetch and decrypt your envelopes locally.');

const storeForm = el('form', 'section-stack is-hidden');
const storeTopRow = el('div', 'inline-form');
const docIdGroup = el('div', 'field-group');
const docIdLabel = el('label', 'field-label', 'Envelope docId (optional)');
docIdLabel.htmlFor = 'doc-id-input';
const docIdInput = el('input', 'input input-mono');
docIdInput.id = 'doc-id-input';
docIdInput.placeholder = 'Auto-generated if blank';
docIdGroup.append(docIdLabel, docIdInput);

const titleGroup = el('div', 'field-group');
const titleLabel = el('label', 'field-label', 'Record Title');
titleLabel.htmlFor = 'record-title-input';
const titleInput = el('input', 'input');
titleInput.id = 'record-title-input';
titleInput.placeholder = 'Encrypted client-side';
titleGroup.append(titleLabel, titleInput);
storeTopRow.append(docIdGroup, titleGroup);

const bodyGroup = el('div', 'field-group');
const bodyLabel = el('label', 'field-label', 'Secret Content');
bodyLabel.htmlFor = 'record-body-input';
const bodyInput = el('textarea', 'textarea textarea-mono');
bodyInput.id = 'record-body-input';
bodyInput.placeholder = 'Never leaves the browser in plaintext';
bodyGroup.append(bodyLabel, bodyInput);

const storeBtnRow = el('div', 'btn-row');
const storeBtn = el('button', 'btn btn-primary', 'Encrypt & Store');
storeBtn.type = 'submit';
storeBtnRow.append(storeBtn);
storeForm.append(storeTopRow, bodyGroup, storeBtnRow);

const searchGroup = el('div', 'field-group is-hidden');
const searchLabel = el('label', 'field-label', 'In-memory filter — 0 search bytes sent to server');
searchLabel.htmlFor = 'search-input';
const searchInput = el('input', 'input');
searchInput.id = 'search-input';
searchInput.type = 'search';
searchInput.placeholder = 'Filter decrypted titles and bodies locally…';
const searchMeta = el('p', 'note-line', '');
searchGroup.append(searchLabel, searchInput, searchMeta);

const recordList = el('div', 'record-list');
vaultStack.append(unlockForm, vaultNotice, storeForm, searchGroup, recordList);
vaultSection.append(vaultHeader, vaultStack);

// ---- 3. Visual Ledger Chain & Witness Simulator ----
const ledgerSection = el('section', 'surface');
const ledgerHeader = el('div', 'panel-header');
ledgerHeader.append(
  el('h2', 'panel-title', 'Ledger Chain & Witness Simulator'),
  el('p', 'panel-subtitle', 'RFC 8785 SHA-256 chaining pinned monotonically in localStorage')
);

const ledgerStack = el('div', 'section-stack');

const ledgerLoadForm = el('form', 'inline-form');
const ledgerIdGroup = el('div', 'field-group');
const ledgerIdLabel = el('label', 'field-label', 'Ledger ID');
ledgerIdLabel.htmlFor = 'ledger-id-input';
const ledgerIdInput = el('input', 'input input-mono');
ledgerIdInput.id = 'ledger-id-input';
ledgerIdInput.value = activeLedgerId;
ledgerIdGroup.append(ledgerIdLabel, ledgerIdInput);
const refreshLedgerBtn = el('button', 'btn', 'Load & Verify');
refreshLedgerBtn.type = 'submit';
ledgerLoadForm.append(ledgerIdGroup, refreshLedgerBtn);

const appendForm = el('form', 'inline-form');
const eventGroup = el('div', 'field-group');
const eventLabel = el('label', 'field-label', 'New Audit Event (plain text or JSON object)');
eventLabel.htmlFor = 'event-payload-input';
const eventInput = el('input', 'input input-mono');
eventInput.id = 'event-payload-input';
eventInput.placeholder = 'e.g. Rotated local audit marker';
eventGroup.append(eventLabel, eventInput);
const appendBtn = el('button', 'btn btn-primary', 'Append Signed Event');
appendBtn.type = 'submit';
appendForm.append(eventGroup, appendBtn);

const witnessBar = el('div', 'btn-row');
const simTruncateBtn = el('button', 'btn btn-danger', 'Simulate Truncated Tail');
simTruncateBtn.type = 'button';
const simTamperBtn = el('button', 'btn btn-danger', 'Simulate Payload Tamper');
simTamperBtn.type = 'button';
const simSwapBtn = el('button', 'btn btn-danger', 'Simulate Head Hash Swap');
simSwapBtn.type = 'button';
const resetChainBtn = el('button', 'btn', 'Reset to Verified Chain');
resetChainBtn.type = 'button';
witnessBar.append(simTruncateBtn, simTamperBtn, simSwapBtn, resetChainBtn);

const ledgerNotice = el('p', 'note-line', 'Non-destructive witness simulators clone the chain in RAM without modifying Atlas or your pin.');
const alarmBox = el('div', 'status-alarm is-hidden', '');
const ledgerTimeline = el('div', 'ledger-timeline');

ledgerStack.append(ledgerLoadForm, appendForm, witnessBar, ledgerNotice, alarmBox, ledgerTimeline);
ledgerSection.append(ledgerHeader, ledgerStack);

primaryCol.append(vaultSection, ledgerSection);

// ---- 4. Live Wire Glass Panel ----
const glassPanel = el('aside', 'surface glass-panel');
const glassHeader = el('div', 'panel-header');
glassHeader.append(
  el('h2', 'panel-title', 'Live Wire Glass'),
  el('p', 'panel-subtitle', 'Every outbound & inbound HTTP exchange inspected live')
);

const glassSummary = el('div', 'glass-summary');
const leakBadge = el('span', 'leak-badge leak-clean', '0 leaked secrets · 0 forbidden keys');
const wireBytesChip = el('span', 'telemetry-chip', 'Sent: 0 B · 0 req');
glassSummary.append(leakBadge, wireBytesChip);

const glassList = el('div', 'glass-list');
glassPanel.append(glassHeader, glassSummary, glassList);

layout.append(primaryCol, glassPanel);
app.append(header, layout);

// ---- Render Helpers ----
function setNotice(node: HTMLElement, text: string, kind: 'neutral' | 'ok' | 'error'): void {
  node.textContent = text;
  if (kind === 'ok') {
    node.className = 'notice-ok';
  } else if (kind === 'error') {
    node.className = 'notice-error';
  } else {
    node.className = 'note-line';
  }
}

function renderStatusBar(): void {
  const state = client.getState();
  if (state === 'deriving') {
    statusBadge.textContent = 'DERIVING';
    statusBadge.className = 'status-badge state-deriving';
  } else if (state === 'unlocked') {
    statusBadge.textContent = 'UNLOCKED';
    statusBadge.className = 'status-badge state-unlocked';
  } else {
    statusBadge.textContent = 'LOCKED';
    statusBadge.className = 'status-badge state-locked';
  }

  const metrics = client.getLastKdfMetrics();
  if (metrics) {
    const mib = (metrics.memoryKiB / 1024).toFixed(1);
    workerReadout.textContent =
      `Argon2id: ${metrics.elapsedMs.toFixed(0)} ms · ${mib} MiB · t=${metrics.iterations} · p=${metrics.parallelism}`;
  } else {
    workerReadout.textContent = 'Argon2id: Idle';
  }

  const pin = client.rollbackScanner.getPin(activeLedgerId);
  pinReadout.textContent = pin
    ? `Pinned Head (${activeLedgerId}): seq #${pin.seq} · ${shortHash(pin.headHash)}`
    : `Pinned Head (${activeLedgerId}): unpinned`;
}

function renderSession(): void {
  const ownerId = client.getAuthenticatedOwnerId();
  const ledgerPanel = ledgerLoadForm.closest('section');
  vaultUsernameInput.value = ownerId ?? '';

  if (ownerId) {
    authBadge.classList.remove('is-hidden');
    authBadgeText.textContent = `Signed in as ${ownerId}`;
    authForm.classList.add('is-hidden');
    authNotice.classList.add('is-hidden');
    vaultSection.classList.remove('is-hidden');
    ledgerPanel?.classList.remove('is-hidden');
  } else {
    authBadge.classList.add('is-hidden');
    authBadgeText.textContent = '';
    authForm.classList.remove('is-hidden');
    authNotice.classList.remove('is-hidden');
    vaultSection.classList.add('is-hidden');
    ledgerPanel?.classList.add('is-hidden');
  }
}

function renderRecords(): void {
  const state = client.getState();
  if (state !== 'unlocked') {
    storeForm.classList.add('is-hidden');
    searchGroup.classList.add('is-hidden');
    recordList.replaceChildren(
      el('div', 'empty-state', 'Locked — decrypted records stay out of DOM and RAM until unlocked.')
    );
    return;
  }

  storeForm.classList.remove('is-hidden');
  searchGroup.classList.remove('is-hidden');

  const all = client.getRecords();
  const filtered = client.search(searchInput.value);
  searchMeta.textContent = `Showing ${filtered.length} of ${all.length} decrypted record(s) · 0 search HTTP requests`;

  if (filtered.length === 0) {
    const msg = all.length === 0
      ? 'No envelopes stored yet for this ownerId. Create your first encrypted record above.'
      : 'No decrypted records match the current in-memory filter.';
    recordList.replaceChildren(el('div', 'empty-state', msg));
    return;
  }

  const cards = filtered.map((rec: VaultRecord) => {
    const card = el('article', 'record-card');
    const meta = el('div', 'record-meta');
    meta.append(
      el('span', '', `${rec.title} · docId: ${rec.docId}`),
      el('span', '', rec.createdAt || rec.updatedAt || 'decrypted')
    );
    card.append(meta, el('pre', 'record-body', rec.body));
    return card;
  });
  recordList.replaceChildren(...cards);
}

function renderLedger(): void {
  if (displayedChain.length === 0) {
    const msg =
      alarmTailSeq !== null
        ? 'Truncated empty chain received (0 events) — violates localStorage rollback pin.'
        : 'No events on this ledger yet. Append your first signed event above.';
    ledgerTimeline.replaceChildren(el('div', 'empty-state', msg));
    return;
  }

  const nodes = displayedChain.map((evt) => {
    const isAlarmNode = alarmTailSeq !== null && evt.seq === alarmTailSeq;
    const node = el('article', isAlarmNode ? 'ledger-node node-alarm' : 'ledger-node');

    const top = el('div', 'ledger-node-top');
    let sigBadgeText = 'Ed25519: Unsigned';
    let sigBadgeClass = 'sig-badge sig-unsigned';

    if (evt.signature && evt.signerPublicKey) {
      const pubFp = shortHash(evt.signerPublicKey);
      const sigFp = shortHash(evt.signature);
      if (evt.verificationStatus === 'verified') {
        sigBadgeText = `Ed25519 Verified · key ${pubFp} · sig ${sigFp}`;
        sigBadgeClass = 'sig-badge sig-verified';
      } else if (evt.verificationStatus === 'invalid') {
        sigBadgeText = `Signature Invalid · key ${pubFp} · sig ${sigFp}`;
        sigBadgeClass = 'sig-badge sig-invalid';
      } else {
        sigBadgeText = `Ed25519 Stored · key ${pubFp} · sig ${sigFp}`;
        sigBadgeClass = 'sig-badge sig-unsigned';
      }
    } else if (evt.signature) {
      sigBadgeText = `Signature stored (no pubkey) · sig ${shortHash(evt.signature)}`;
      sigBadgeClass = 'sig-badge sig-unsigned';
    }

    top.append(
      el('span', '', `seq #${evt.seq}`),
      el('span', isAlarmNode ? 'sig-badge sig-invalid' : sigBadgeClass, isAlarmNode ? 'INTEGRITY ALARM' : sigBadgeText)
    );

    const hashLine = el('div', 'ledger-hash', `${shortHash(evt.prevHash)} -> ${evt.hash ?? '—'}`);
    const payloadText = typeof evt.payload === 'string' ? evt.payload : JSON.stringify(evt.payload);
    const payloadLine = el('pre', 'ledger-payload', payloadText);

    node.append(top, hashLine, payloadLine);
    return node;
  });

  ledgerTimeline.replaceChildren(...nodes);
}

function renderWireGlass(): void {
  const history = client.wireGlass.getHistory();
  let totalLeaks = 0;
  let totalForbidden = 0;

  for (const snap of history) {
    totalLeaks += snap.leakedSecretsCount;
    totalForbidden += snap.forbiddenKeysFound.length;
  }

  leakBadge.textContent = `${totalLeaks} leaked secrets · ${totalForbidden} forbidden keys`;
  leakBadge.className = totalLeaks > 0 || totalForbidden > 0 ? 'leak-badge leak-alert' : 'leak-badge leak-clean';
  wireBytesChip.textContent = `Sent: ${formatBytes(client.getTotalRequestBytes())} · ${history.length} req`;

  if (history.length === 0) {
    glassList.replaceChildren(el('div', 'empty-state', 'No HTTP exchanges recorded yet (or cleared on lock).'));
    return;
  }

  const items = history.map((snap) => {
    const hasAlert = snap.leakedSecretsCount > 0 || snap.forbiddenKeysFound.length > 0;
    const entry = el('article', hasAlert ? 'glass-entry entry-alert' : 'glass-entry');

    const head = el('div', 'glass-entry-head');
    head.append(
      el('span', '', `${snap.method} ${snap.path} · HTTP ${snap.status}`),
      el('span', '', `↑ ${formatBytes(snap.requestBytes)} · ↓ ${formatBytes(snap.responseBytes)}`)
    );

    entry.append(head);

    if (hasAlert) {
      const forbiddenStr = snap.forbiddenKeysFound.length > 0 ? snap.forbiddenKeysFound.join(', ') : 'none';
      entry.append(
        el('div', 'notice-error', `Leaks: ${snap.leakedSecretsCount} · Forbidden keys: ${forbiddenStr}`)
      );
    }

    if (snap.method !== 'GET') {
      entry.append(
        el('div', 'field-label', 'Outbound payload preview'),
        el('pre', 'glass-preview', snap.requestPreview)
      );
    }

    entry.append(
      el('div', 'field-label', 'Server response preview'),
      el('pre', 'glass-preview', snap.responsePreview)
    );
    return entry;
  });

  glassList.replaceChildren(...items);
}

function renderAll(): void {
  renderStatusBar();
  renderSession();
  renderRecords();
  renderLedger();
  renderWireGlass();
}

function showAlarm(code: 'ROLLBACK_DETECTED' | 'FORK_OR_EQUIVOCATION', detail: string): void {
  alarmBox.textContent = `CRITICAL ALARM — ${code}: ${detail} (MongoDB Atlas and localStorage pin were NOT modified.)`;
  alarmBox.className = 'status-alarm';
}

function clearAlarm(): void {
  alarmBox.textContent = '';
  alarmBox.className = 'status-alarm is-hidden';
  alarmTailSeq = null;
}

async function handleSessionExpired(err: unknown): Promise<boolean> {
  const msg = err instanceof Error ? err.message : '';
  if (!/\b401\b|Unauthorized/i.test(msg)) return false;
  const stillValid = await client.checkSession();
  if (stillValid) return false;

  client.lock();
  passInput.value = '';
  verifiedChain = [];
  displayedChain = [];
  clearAlarm();
  setNotice(authNotice, 'Session expired or signed out. Please sign in again (rollback pins remain intact).', 'error');
  renderAll();
  return true;
}

async function refreshLedger(): Promise<void> {
  if (!client.getAuthenticatedOwnerId()) return;
  const candidate = ledgerIdInput.value.trim();
  if (!candidate) {
    setNotice(ledgerNotice, 'Ledger ID cannot be empty.', 'error');
    return;
  }
  activeLedgerId = candidate;

  try {
    const { events } = await client.loadAndVerifyLedger(activeLedgerId);
    verifiedChain = events;
    displayedChain = events;
    clearAlarm();
    setNotice(
      ledgerNotice,
      events.length > 0
        ? `Chain verified (${events.length} event(s)). Monotonic pin checked.`
        : 'Ledger is empty and verified.',
      'ok'
    );
  } catch (err: unknown) {
    if (await handleSessionExpired(err)) return;
    const msg = err instanceof Error ? err.message : 'Ledger verification failed';
    if (msg === 'ROLLBACK_DETECTED' || msg === 'FORK_OR_EQUIVOCATION') {
      showAlarm(msg, 'Server ledger response failed localStorage rollback / RFC 8785 verification.');
    } else {
      setNotice(ledgerNotice, msg, 'error');
    }
  }
  renderAll();
}

async function runSimulation(mode: 'truncate' | 'tamper' | 'swap'): Promise<void> {
  if (verifiedChain.length === 0) {
    setNotice(ledgerNotice, 'Append at least 1 event first so there is a pinned chain to test against.', 'error');
    return;
  }

  const tail = verifiedChain[verifiedChain.length - 1];
  const simulated =
    mode === 'truncate'
      ? client.rollbackScanner.simulateTruncateTail(verifiedChain)
      : mode === 'tamper'
        ? client.rollbackScanner.simulateTamperPayload(verifiedChain)
        : client.rollbackScanner.simulateSwapHeadHash(verifiedChain);

  displayedChain = simulated;
  alarmTailSeq = tail.seq;

  try {
    await client.rollbackScanner.validate(activeLedgerId, simulated);
    setNotice(ledgerNotice, 'Unexpected: simulation passed validation.', 'error');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Verification error';
    if (msg === 'ROLLBACK_DETECTED') {
      showAlarm('ROLLBACK_DETECTED', `Simulated truncated tail (server seq dropped below pinned seq #${tail.seq}).`);
    } else if (msg === 'FORK_OR_EQUIVOCATION') {
      const reason =
        mode === 'tamper'
          ? 'Simulated payload mutation broke the recomputed RFC 8785 SHA-256 hash.'
          : 'Simulated head hash mismatch contradicted the verified chain and pin.';
      showAlarm('FORK_OR_EQUIVOCATION', reason);
    } else {
      setNotice(ledgerNotice, msg, 'error');
    }
  }

  renderLedger();
}

// ---- Event Wiring ----
async function submitAuth(mode: 'login' | 'register'): Promise<void> {
  const ownerId = ownerInput.value.trim();
  const authPassword = authPassInput.value;
  authPassInput.value = '';

  if (!ownerId || !authPassword) {
    setNotice(authNotice, 'Enter both an Owner ID and an Account Password.', 'error');
    return;
  }
  if (mode === 'register' && authPassword.length < 12) {
    setNotice(authNotice, 'Account password must be at least 12 characters.', 'error');
    return;
  }

  signInBtn.disabled = true;
  registerBtn.disabled = true;
  setNotice(authNotice, mode === 'register' ? 'Creating account…' : 'Signing in…', 'neutral');

  try {
    if (mode === 'register') {
      await client.register(ownerId, authPassword);
    } else {
      await client.login(ownerId, authPassword);
    }
    setNotice(
      authNotice,
      'Account password authenticates your server session only — keep it separate from your vault master passphrase.',
      'neutral'
    );
    renderAll();
    await refreshLedger();
  } catch (err: unknown) {
    setNotice(authNotice, err instanceof Error ? err.message : 'Authentication failed.', 'error');
    renderAll();
  } finally {
    signInBtn.disabled = false;
    registerBtn.disabled = false;
  }
}

authForm.addEventListener('submit', (event) => {
  event.preventDefault();
  void submitAuth('login');
});

registerBtn.addEventListener('click', () => {
  void submitAuth('register');
});

signOutBtn.addEventListener('click', async () => {
  signOutBtn.disabled = true;
  try {
    await client.logout();
  } finally {
    signOutBtn.disabled = false;
    passInput.value = '';
    authPassInput.value = '';
    docIdInput.value = '';
    titleInput.value = '';
    bodyInput.value = '';
    searchInput.value = '';
    eventInput.value = '';
    verifiedChain = [];
    displayedChain = [];
    clearAlarm();
    setNotice(authNotice, 'Signed out and RAM wiped. Persistent ledger rollback pins remain intact.', 'neutral');
    setNotice(vaultNotice, 'Vault is locked. Enter a passphrase to fetch and decrypt your envelopes locally.', 'neutral');
    renderAll();
  }
});

toggleGlassBtn.addEventListener('click', () => {
  glassVisible = !glassVisible;
  glassPanel.classList.toggle('is-hidden', !glassVisible);
  layout.classList.toggle('glass-collapsed', !glassVisible);
  toggleGlassBtn.textContent = glassVisible ? 'Hide Wire Glass' : 'Show Wire Glass';
});

wipeBtn.addEventListener('click', () => {
  client.lock();
  passInput.value = '';
  docIdInput.value = '';
  titleInput.value = '';
  bodyInput.value = '';
  searchInput.value = '';
  eventInput.value = '';
  clearAlarm();
  displayedChain = verifiedChain;
  setNotice(vaultNotice, 'RAM wiped and vault locked. Persistent ledger rollback pins remain intact.', 'neutral');
  renderAll();
});

unlockForm.addEventListener('submit', async (event) => {
  event.preventDefault();

  const password = passInput.value;
  passInput.value = '';
  if (!password) {
    setNotice(vaultNotice, 'Enter a passphrase to unlock.', 'error');
    return;
  }

  unlockBtn.disabled = true;
  setNotice(vaultNotice, 'Deriving Argon2id KEK off-thread in Web Worker…', 'neutral');
  statusBadge.textContent = 'DERIVING';
  statusBadge.className = 'status-badge state-deriving';

  try {
    const result = await client.unlock(password);
    if (result.totalCount === 0) {
      setNotice(vaultNotice, 'Vault unlocked (0 envelopes stored yet — create your first encrypted record below).', 'ok');
    } else if (result.failedCount > 0) {
      setNotice(
        vaultNotice,
        `Decrypted ${result.unlockedCount} of ${result.totalCount} envelope(s) (${result.failedCount} locked with a different passphrase).`,
        'ok'
      );
    } else {
      setNotice(vaultNotice, `Decrypted ${result.unlockedCount} envelope(s) locally in RAM.`, 'ok');
    }
  } catch (err: unknown) {
    if (await handleSessionExpired(err)) return;
    setNotice(vaultNotice, err instanceof Error ? err.message : 'Unlock failed.', 'error');
  } finally {
    unlockBtn.disabled = false;
    renderAll();
  }
});

storeForm.addEventListener('submit', async (event) => {
  event.preventDefault();

  const title = titleInput.value;
  const body = bodyInput.value;
  const docId = docIdInput.value;

  storeBtn.disabled = true;
  try {
    const saved = await client.saveRecord({ docId, title, body });
    docIdInput.value = '';
    titleInput.value = '';
    bodyInput.value = '';
    setNotice(vaultNotice, `Encrypted locally and stored ciphertext envelope '${saved.docId}'.`, 'ok');
  } catch (err: unknown) {
    if (await handleSessionExpired(err)) return;
    setNotice(vaultNotice, err instanceof Error ? err.message : 'Encrypt & store failed.', 'error');
  } finally {
    storeBtn.disabled = false;
    renderAll();
  }
});

searchInput.addEventListener('input', () => {
  renderRecords();
});

ledgerLoadForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  await refreshLedger();
});

appendForm.addEventListener('submit', async (event) => {
  event.preventDefault();

  const raw = eventInput.value.trim();
  if (!raw) {
    setNotice(ledgerNotice, 'Enter an event message or JSON object to append.', 'error');
    return;
  }

  let payload: unknown = { message: raw, createdAt: new Date().toISOString() };
  if (raw.startsWith('{') || raw.startsWith('[')) {
    try {
      payload = JSON.parse(raw);
    } catch {
      setNotice(ledgerNotice, 'Malformed JSON in event payload.', 'error');
      return;
    }
  }

  appendBtn.disabled = true;
  try {
    const candidate = ledgerIdInput.value.trim();
    if (!candidate) throw new Error('Ledger ID cannot be empty.');
    activeLedgerId = candidate;

    const appended = await client.appendLedgerEvent(activeLedgerId, payload, verifiedChain);
    eventInput.value = '';
    await refreshLedger();
    const sigMsg = appended.signedOnSubmit
      ? 'Ed25519 signature verified by server on submit.'
      : 'Appended without Ed25519 (not supported in this browser).';
    setNotice(ledgerNotice, `Appended seq #${appended.sequenceNum} (${shortHash(appended.hash)}). ${sigMsg}`, 'ok');
  } catch (err: unknown) {
    if (await handleSessionExpired(err)) return;
    setNotice(ledgerNotice, err instanceof Error ? err.message : 'Append failed.', 'error');
    renderAll();
  } finally {
    appendBtn.disabled = false;
  }
});

simTruncateBtn.addEventListener('click', () => {
  void runSimulation('truncate');
});
simTamperBtn.addEventListener('click', () => {
  void runSimulation('tamper');
});
simSwapBtn.addEventListener('click', () => {
  void runSimulation('swap');
});
resetChainBtn.addEventListener('click', () => {
  displayedChain = verifiedChain;
  clearAlarm();
  setNotice(ledgerNotice, 'Reset view to verified ledger chain.', 'ok');
  renderLedger();
});

async function bootSession(): Promise<void> {
  try {
    const ownerId = await client.checkSession();
    if (ownerId) {
      renderAll();
      await refreshLedger();
      return;
    }
  } catch {
    // Stay signed out if session probe fails
  }
  renderAll();
}

renderAll();
void bootSession();