// Every page of the site. Each view gets (root, route, ctx) and renders into root.
// ctx = { api, state, go, refreshMe }

import { CONFIG } from './config.js';
import { ApiError } from './api-client.js';
import * as keystore from './crypto/keystore.js';
import { fingerprint } from './crypto/field.js';
import { castVote, votedReceipt, NotEligibleError } from './vote.js';
import { esc, relativeTime, statusChip, errorMessage, copyText, plural } from './ui.js';

const $ = (root, sel) => root.querySelector(sel);

/* ---------- Sign in ---------- */

async function signin(root, _route, ctx) {
  root.innerHTML = `
    <section class="narrow card">
      <h1>Sign in</h1>
      <p class="lede">Use your Davidson email. We use it only to make sure each person gets one voting key. It is never attached to your ballots.</p>
      <form id="email-form" class="stack-form" novalidate>
        <label for="email">Davidson email</label>
        <input id="email" type="email" autocomplete="email" placeholder="yourname@${CONFIG.EMAIL_DOMAIN}" required>
        <p class="field-error" id="email-error" role="alert"></p>
        <button class="btn btn-primary" type="submit">Send me a code</button>
      </form>
      <form id="code-form" class="stack-form" hidden novalidate>
        <label for="code">6-digit code</label>
        <input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456" required>
        <p class="hint" id="code-hint"></p>
        <p class="field-error" id="code-error" role="alert"></p>
        <button class="btn btn-primary" type="submit">Sign in</button>
        <button class="btn btn-link" type="button" id="change-email">Use a different email</button>
      </form>
    </section>`;

  const emailForm = $(root, '#email-form');
  const codeForm = $(root, '#code-form');
  let email = '';

  emailForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    email = $(root, '#email').value.trim().toLowerCase();
    const errEl = $(root, '#email-error');
    errEl.textContent = '';
    if (!email.endsWith('@' + CONFIG.EMAIL_DOMAIN)) {
      errEl.textContent = `Use your @${CONFIG.EMAIL_DOMAIN} email.`;
      return;
    }
    const btn = emailForm.querySelector('button');
    btn.disabled = true;
    try {
      const res = await ctx.api.requestCode(email);
      emailForm.hidden = true;
      codeForm.hidden = false;
      $(root, '#code-hint').textContent = res.demoCode
        ? `Demo: the code is ${res.demoCode}.`
        : `We sent a code to ${email}.`;
      $(root, '#code').focus();
    } catch (err) {
      errEl.textContent = errorMessage(err);
    } finally {
      btn.disabled = false;
    }
  });

  codeForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $(root, '#code-error');
    errEl.textContent = '';
    const btn = codeForm.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      await ctx.api.verifyCode(email, $(root, '#code').value.trim());
      await ctx.refreshMe();
      ctx.go('home');
    } catch (err) {
      errEl.textContent = errorMessage(err);
      btn.disabled = false;
    }
  });

  $(root, '#change-email').addEventListener('click', () => {
    codeForm.hidden = true;
    emailForm.hidden = false;
  });
}

/* ---------- Key setup ---------- */

async function setup(root, _route, ctx) {
  const local = keystore.getPublicKey();
  const server = ctx.state.me.pubkey;

  if (local && !server) return finishRegistration(root, ctx, local);
  if (!local && server) return restoreScreen(root, ctx, true);
  if (local && server) return ctx.go('home');

  root.innerHTML = `
    <section class="narrow card">
      <h1>Make your voting key</h1>
      <p class="lede">Your browser creates a secret key that lets you vote without anyone, including us, seeing who you are. Pick a password to lock it.</p>
      <form id="key-form" class="stack-form" novalidate>
        <label for="pw">Password</label>
        <input id="pw" type="password" autocomplete="new-password" minlength="${CONFIG.MIN_PASSWORD_LENGTH}" required>
        <div class="meter" aria-hidden="true"><span id="meter-bar"></span></div>
        <p class="hint" id="pw-hint">At least ${CONFIG.MIN_PASSWORD_LENGTH} characters. A short sentence works well.</p>
        <label for="pw2">Type it again</label>
        <input id="pw2" type="password" autocomplete="new-password" required>
        <label class="check"><input type="checkbox" id="ack"> I understand that if I forget this password, nobody can recover my key.</label>
        <p class="field-error" id="key-error" role="alert"></p>
        <button class="btn btn-primary" type="submit">Create my key</button>
      </form>
      <div id="key-progress" hidden>
        <p class="progress-label">Locking your key…</p>
        <div class="meter"><span id="kdf-bar"></span></div>
      </div>
      <p class="aside">Already made a key on another device? <a href="#key">Restore from a backup</a>.</p>
    </section>`;

  const pw = $(root, '#pw');
  pw.addEventListener('input', () => {
    const pct = Math.min(100, (pw.value.length / (CONFIG.MIN_PASSWORD_LENGTH + 8)) * 100);
    const bar = $(root, '#meter-bar');
    bar.style.width = pct + '%';
    bar.dataset.ok = pw.value.length >= CONFIG.MIN_PASSWORD_LENGTH ? '1' : '0';
  });

  $(root, '#key-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $(root, '#key-error');
    err.textContent = '';
    if (pw.value.length < CONFIG.MIN_PASSWORD_LENGTH) {
      err.textContent = `Use at least ${CONFIG.MIN_PASSWORD_LENGTH} characters.`;
      return;
    }
    if (pw.value !== $(root, '#pw2').value) { err.textContent = 'The passwords do not match.'; return; }
    if (!$(root, '#ack').checked) { err.textContent = 'Please tick the box to continue.'; return; }

    $(root, '#key-form').hidden = true;
    $(root, '#key-progress').hidden = false;
    try {
      const { pk } = await keystore.createIdentity(pw.value, (p) => {
        $(root, '#kdf-bar').style.width = Math.round(p * 100) + '%';
      });
      pw.value = '';
      $(root, '#pw2').value = '';
      await ctx.api.registerIdentity(pk);
      await ctx.refreshMe();
      keyReady(root, ctx, pk);
    } catch (e2) {
      $(root, '#key-progress').hidden = true;
      $(root, '#key-form').hidden = false;
      err.textContent = errorMessage(e2);
      if (keystore.hasIdentity()) ctx.go('setup');
    }
  });
}

function keyReady(root, ctx, pk) {
  root.innerHTML = `
    <section class="narrow card">
      <div class="stamp-badge" aria-hidden="true">✓</div>
      <h1>Your voting key is ready</h1>
      <p class="lede">It is saved, locked, in this browser. Key fingerprint <code>${esc(fingerprint(pk))}</code>.</p>
      <div class="notice">
        <strong>Save a backup.</strong> If you clear your browser data or switch devices, you will need it. The backup is still locked with your password.
      </div>
      <div class="row-actions">
        <button class="btn" id="copy-backup">Copy backup</button>
        <button class="btn btn-primary" id="continue">See open polls</button>
      </div>
      <textarea id="backup-fallback" class="mono" rows="4" hidden readonly></textarea>
      <p class="hint" id="copy-status" role="status"></p>
    </section>`;
  $(root, '#copy-backup').addEventListener('click', async () => {
    const ok = await copyText(keystore.exportBackup(), $(root, '#backup-fallback'));
    $(root, '#copy-status').textContent = ok ? 'Backup copied. Paste it somewhere safe.' : 'Copy the text above and keep it somewhere safe.';
  });
  $(root, '#continue').addEventListener('click', () => ctx.go('home'));
}

function finishRegistration(root, ctx, pk) {
  root.innerHTML = `
    <section class="narrow card">
      <h1>Finish setting up</h1>
      <p class="lede">This browser has a voting key (<code>${esc(fingerprint(pk))}</code>), but it has not been registered with your account yet.</p>
      <p class="field-error" id="reg-error" role="alert"></p>
      <button class="btn btn-primary" id="register">Register this key</button>
    </section>`;
  $(root, '#register').addEventListener('click', async (e) => {
    e.target.disabled = true;
    try {
      await ctx.api.registerIdentity(pk);
      await ctx.refreshMe();
      ctx.go('home');
    } catch (err) {
      $(root, '#reg-error').textContent = errorMessage(err);
      e.target.disabled = false;
    }
  });
}

function restoreForm(prefix) {
  return `
    <form id="${prefix}-form" class="stack-form" novalidate>
      <label for="${prefix}-json">Backup text</label>
      <textarea id="${prefix}-json" class="mono" rows="4" required></textarea>
      <label for="${prefix}-pw">Password for that key</label>
      <input id="${prefix}-pw" type="password" autocomplete="current-password" required>
      <p class="field-error" id="${prefix}-error" role="alert"></p>
      <button class="btn btn-primary" type="submit">Restore key</button>
    </form>`;
}

function bindRestore(root, ctx, prefix) {
  $(root, `#${prefix}-form`).addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $(root, `#${prefix}-error`);
    err.textContent = '';
    const btn = e.target.querySelector('button');
    btn.disabled = true;
    try {
      const { pk } = await keystore.importBackup($(root, `#${prefix}-json`).value.trim(), $(root, `#${prefix}-pw`).value);
      if (ctx.state.me.pubkey && ctx.state.me.pubkey !== pk) {
        err.textContent = 'Restored, but this is not the key registered to your account. Voting will not work with it.';
      } else {
        ctx.go(ctx.state.me.pubkey ? 'home' : 'setup');
      }
    } catch (e2) {
      err.textContent = errorMessage(e2);
    } finally {
      btn.disabled = false;
    }
  });
}

function restoreScreen(root, ctx) {
  root.innerHTML = `
    <section class="narrow card">
      <h1>Restore your voting key</h1>
      <p class="lede">Your account already has a voting key, but it is not in this browser. Paste the backup you saved when you made it.</p>
      ${restoreForm('restore')}
      <p class="aside">Lost the backup? Ask the poll organizer to reset your key. Resets only apply to polls that have not opened yet, so nobody can vote twice.</p>
    </section>`;
  bindRestore(root, ctx, 'restore');
}

/* ---------- Home: poll list ---------- */

const ballotArt = `
  <svg class="hero-art" viewBox="0 0 320 240" role="img" aria-label="A folded ballot going into a ballot box">
    <defs>
      <linearGradient id="box" x1="0" x2="0" y1="0" y2="1">
        <stop offset="0" stop-color="var(--red)"/><stop offset="1" stop-color="var(--red-deep)"/>
      </linearGradient>
    </defs>
    <ellipse cx="160" cy="222" rx="128" ry="12" fill="var(--shadow)"/>
    <rect x="58" y="104" width="204" height="116" rx="10" fill="url(#box)"/>
    <rect x="58" y="104" width="204" height="8" rx="4" fill="var(--red-light)" opacity=".55"/>
    <rect x="44" y="88" width="232" height="26" rx="8" fill="var(--ink)"/>
    <rect x="112" y="96" width="96" height="9" rx="4.5" fill="var(--bg)" opacity=".9"/>
    <g class="ballot-drop">
      <rect x="120" y="14" width="80" height="94" rx="4" fill="var(--paper)" stroke="var(--line)" transform="rotate(-6 160 60)"/>
      <g transform="rotate(-6 160 60)">
        <rect x="132" y="30" width="12" height="12" rx="2" fill="none" stroke="var(--ink)" stroke-width="2"/>
        <path d="M134 36l4 4 7-9" fill="none" stroke="var(--red)" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
        <rect x="150" y="33" width="36" height="5" rx="2.5" fill="var(--muted)"/>
        <rect x="132" y="52" width="12" height="12" rx="2" fill="none" stroke="var(--ink)" stroke-width="2"/>
        <rect x="150" y="55" width="30" height="5" rx="2.5" fill="var(--muted)" opacity=".6"/>
        <rect x="132" y="74" width="12" height="12" rx="2" fill="none" stroke="var(--ink)" stroke-width="2"/>
        <rect x="150" y="77" width="26" height="5" rx="2.5" fill="var(--muted)" opacity=".6"/>
      </g>
    </g>
    <text x="160" y="176" text-anchor="middle" class="box-label">NO NAMES</text>
  </svg>`;

function pollRow(p) {
  const receipt = votedReceipt(p.id);
  const when = p.status === 'closed' ? `closed ${relativeTime(p.closesAt)}` : p.closesAt ? `closes ${relativeTime(p.closesAt)}` : '';
  const meta = [plural(p.memberCount, 'voter'), plural(p.ballotCount, 'ballot'), when].filter(Boolean).join(' · ');
  const target = p.status === 'closed' ? `results-${p.id}` : `poll-${p.id}`;
  return `
    <a class="poll-row" href="#${target}">
      <div class="poll-row-main">
        <div class="poll-row-top">${statusChip(p.status)}${receipt ? '<span class="chip chip-voted">You voted</span>' : ''}${p.isCreator ? '<span class="chip chip-mine">Yours</span>' : ''}</div>
        <h3>${esc(p.title)}</h3>
        <p class="meta">${esc(meta)}</p>
      </div>
      <span class="poll-row-go" aria-hidden="true">→</span>
    </a>`;
}

async function home(root, _route, ctx) {
  const polls = await ctx.api.listPolls();
  const open = polls.filter((p) => p.status === 'open');
  const drafts = polls.filter((p) => p.status === 'draft' && p.isCreator);
  const closed = polls.filter((p) => p.status === 'closed');
  const group = (title, list, empty) => `
    <section class="group">
      <h2>${title}</h2>
      ${list.length ? `<div class="poll-list">${list.map(pollRow).join('')}</div>` : `<p class="empty">${empty}</p>`}
    </section>`;

  root.innerHTML = `
    <section class="hero">
      <div class="hero-text">
        <h1>Your vote counts. Your name doesn’t.</h1>
        <p class="lede">Polls for Davidson students and faculty. Every eligible person gets exactly one ballot, and nobody can see who cast it.</p>
        <div class="row-actions">
          <a class="btn btn-primary" href="#new">Start a poll</a>
          <a class="btn" href="#how">How it stays anonymous</a>
        </div>
      </div>
      ${ballotArt}
    </section>
    ${group('Open now', open, 'No open polls right now.')}
    ${drafts.length ? group('Your drafts', drafts, '') : ''}
    ${group('Closed', closed, 'Nothing closed yet.')}`;
}

/* ---------- Create poll ---------- */

async function create(root, _route, ctx) {
  const defaultClose = new Date(Date.now() + 7 * 864e5);
  defaultClose.setMinutes(0, 0, 0);
  const local = new Date(defaultClose.getTime() - defaultClose.getTimezoneOffset() * 6e4).toISOString().slice(0, 16);

  root.innerHTML = `
    <section class="narrow">
      <h1>Start a poll</h1>
      <p class="lede">Write a question, list the choices, and decide who can vote.</p>
      <form id="poll-form" class="stack-form card" novalidate>
        <label for="title">Question</label>
        <input id="title" maxlength="140" placeholder="Which day works best for the review session?" required>
        <label for="desc">Details <span class="optional">optional</span></label>
        <textarea id="desc" rows="2" maxlength="500"></textarea>

        <fieldset>
          <legend>Choices</legend>
          <div id="options"></div>
          <button type="button" class="btn btn-link" id="add-option">+ Add a choice</button>
        </fieldset>

        <fieldset>
          <legend>Who can vote</legend>
          <label class="radio"><input type="radio" name="elig" value="all" checked> Anyone with a Davidson voting key</label>
          <label class="radio"><input type="radio" name="elig" value="list"> Only people I list</label>
          <div id="email-box" hidden>
            <label for="emails">Davidson emails, one per line or separated by commas</label>
            <textarea id="emails" rows="4" class="mono" placeholder="abc@davidson.edu&#10;xyz@davidson.edu"></textarea>
          </div>
        </fieldset>

        <label for="closes">Voting closes</label>
        <input id="closes" type="datetime-local" value="${local}" required>

        <p class="field-error" id="form-error" role="alert"></p>
        <button class="btn btn-primary" type="submit">Save draft</button>
        <p class="hint">You can review it before opening. Once a poll opens, the voter list is locked.</p>
      </form>
    </section>`;

  const optionsEl = $(root, '#options');
  const addOption = (value = '') => {
    const n = optionsEl.children.length + 1;
    if (n > 10) return;
    const row = document.createElement('div');
    row.className = 'option-edit';
    row.innerHTML = `<input aria-label="Choice ${n}" maxlength="80" placeholder="Choice ${n}">
      <button type="button" class="icon-btn" aria-label="Remove choice">×</button>`;
    row.querySelector('input').value = value;
    row.querySelector('button').addEventListener('click', () => {
      if (optionsEl.children.length > 2) row.remove();
    });
    optionsEl.appendChild(row);
  };
  addOption();
  addOption();
  $(root, '#add-option').addEventListener('click', () => {
    addOption();
    optionsEl.lastElementChild?.querySelector('input').focus();
  });

  root.querySelectorAll('input[name=elig]').forEach((r) => r.addEventListener('change', () => {
    $(root, '#email-box').hidden = root.querySelector('input[name=elig]:checked').value !== 'list';
  }));

  $(root, '#poll-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $(root, '#form-error');
    err.textContent = '';
    const title = $(root, '#title').value.trim();
    const options = [...optionsEl.querySelectorAll('input')].map((i) => i.value.trim()).filter(Boolean);
    const eligibility = root.querySelector('input[name=elig]:checked').value;
    const emails = $(root, '#emails').value.split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
    const closes = $(root, '#closes').value;

    if (!title) { err.textContent = 'Write a question.'; return; }
    if (options.length < 2) { err.textContent = 'Add at least two choices.'; return; }
    if (new Set(options.map((o) => o.toLowerCase())).size !== options.length) { err.textContent = 'Each choice must be different.'; return; }
    if (eligibility === 'list') {
      const bad = emails.filter((m) => !m.endsWith('@' + CONFIG.EMAIL_DOMAIN));
      if (!emails.length) { err.textContent = 'List at least one email.'; return; }
      if (bad.length) { err.textContent = `Not a Davidson email: ${bad.slice(0, 3).join(', ')}`; return; }
    }
    if (!closes || new Date(closes) <= new Date()) { err.textContent = 'Pick a closing time in the future.'; return; }

    const btn = e.target.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      const { id } = await ctx.api.createPoll({
        title, description: $(root, '#desc').value.trim(), options, eligibility,
        emails: eligibility === 'list' ? emails : [], closesAt: new Date(closes).toISOString(),
      });
      ctx.go(`poll-${id}`);
    } catch (e2) {
      err.textContent = errorMessage(e2);
      btn.disabled = false;
    }
  });
}

/* ---------- Poll: vote ---------- */

const STAGES = [
  ['tree', 'Checking the voter list'],
  ['unlock', 'Unlocking your key'],
  ['prove', 'Building your zero-knowledge proof'],
  ['submit', 'Dropping your ballot in the box'],
];

function ballotHeader(p) {
  return `
    <header class="ballot-head">
      <div class="ballot-meta">${statusChip(p.status)}<span>${esc(plural(p.memberCount, 'eligible voter'))}</span>${p.closesAt ? `<span>closes ${esc(relativeTime(p.closesAt))}</span>` : ''}</div>
      <h1>${esc(p.title)}</h1>
      ${p.description ? `<p class="lede">${esc(p.description)}</p>` : ''}
    </header>`;
}

async function poll(root, route, ctx) {
  const p = await ctx.api.getPoll(route.id);
  if (p.status === 'closed') return ctx.go(`results-${p.id}`);
  const receipt = votedReceipt(p.id);

  if (p.status === 'draft') {
    root.innerHTML = `
      <article class="ballot">
        ${ballotHeader(p)}
        <ol class="choices preview">${p.options.map((o) => `<li><span class="box"></span>${esc(o)}</li>`).join('')}</ol>
      </article>
      ${p.isCreator ? `
        <section class="card narrow creator-panel">
          <h2>Ready to open?</h2>
          <p>${esc(plural(p.memberCount, 'person'))} with a registered voting key can vote right now. When you open the poll, that list is locked in. People who register later cannot join this poll.</p>
          <p class="field-error" id="open-error" role="alert"></p>
          <button class="btn btn-primary" id="open-poll">Open voting</button>
        </section>` : '<p class="narrow empty">This poll has not opened yet.</p>'}`;
    $(root, '#open-poll')?.addEventListener('click', async (e) => {
      e.target.disabled = true;
      try {
        await ctx.api.openPoll(p.id);
        poll(root, route, ctx);
      } catch (err) {
        $(root, '#open-error').textContent = errorMessage(err);
        e.target.disabled = false;
      }
    });
    return;
  }

  if (receipt) {
    root.innerHTML = `
      <article class="ballot">
        ${ballotHeader(p)}
        ${receiptBlock(p, receipt.nullifier)}
      </article>`;
    return;
  }

  root.innerHTML = `
    <article class="ballot">
      ${ballotHeader(p)}
      <form id="ballot-form" novalidate>
        <fieldset class="choices">
          <legend class="sr-only">Choices</legend>
          ${p.options.map((o, i) => `
            <label class="choice">
              <input type="radio" name="choice" value="${i}">
              <span class="box" aria-hidden="true"></span>
              <span class="choice-text">${esc(o)}</span>
            </label>`).join('')}
        </fieldset>
        <p class="field-error" id="ballot-error" role="alert"></p>
        <div class="ballot-foot">
          <button class="btn btn-primary btn-big" type="submit">Cast anonymous ballot</button>
          <p class="hint">Your ballot is checked with a zero-knowledge proof. The server learns that an eligible voter voted, not which one.</p>
        </div>
      </form>
    </article>
    ${p.isCreator ? `<p class="narrow creator-close"><button class="btn btn-link" id="close-poll">Close this poll now</button></p>` : ''}
    <dialog id="vote-dialog" aria-labelledby="dlg-title">
      <form method="dialog" id="pw-form" class="stack-form">
        <h2 id="dlg-title">Confirm your ballot</h2>
        <p>You are voting for <strong id="dlg-choice"></strong>. This cannot be changed.</p>
        <label for="vote-pw">Password for your voting key</label>
        <input id="vote-pw" type="password" autocomplete="current-password" required>
        <p class="field-error" id="pw-error" role="alert"></p>
        <div class="row-actions">
          <button class="btn" type="button" id="dlg-cancel">Cancel</button>
          <button class="btn btn-primary" type="submit">Cast ballot</button>
        </div>
      </form>
      <div id="stages" hidden>
        <h2>Casting your ballot</h2>
        <ol class="stages">${STAGES.map(([k, label]) => `<li data-stage="${k}"><span class="dot"></span>${label}</li>`).join('')}</ol>
      </div>
    </dialog>`;

  const dialog = $(root, '#vote-dialog');
  let choice = null;

  $(root, '#ballot-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const picked = root.querySelector('input[name=choice]:checked');
    if (!picked) { $(root, '#ballot-error').textContent = 'Pick one choice first.'; return; }
    $(root, '#ballot-error').textContent = '';
    choice = Number(picked.value);
    $(root, '#dlg-choice').textContent = p.options[choice];
    $(root, '#pw-form').hidden = false;
    $(root, '#stages').hidden = true;
    $(root, '#pw-error').textContent = '';
    dialog.showModal();
    $(root, '#vote-pw').focus();
  });

  $(root, '#dlg-cancel').addEventListener('click', () => dialog.close());

  $(root, '#pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pwInput = $(root, '#vote-pw');
    const password = pwInput.value;
    pwInput.value = '';
    $(root, '#pw-form').hidden = true;
    $(root, '#stages').hidden = false;
    const items = [...root.querySelectorAll('.stages li')];
    items.forEach((li) => { li.className = ''; });
    const mark = (name) => {
      const at = STAGES.findIndex(([k]) => k === name);
      items.forEach((li, i) => { li.className = i < at ? 'done' : i === at ? 'active' : ''; });
    };
    try {
      const { nullifier } = await castVote({ poll: p, choice, password }, mark);
      items.forEach((li) => { li.className = 'done'; });
      await new Promise((r) => setTimeout(r, 350));
      dialog.close();
      root.querySelector('.ballot').innerHTML = ballotHeader(p) + receiptBlock(p, nullifier);
    } catch (err) {
      if (err instanceof keystore.WrongPasswordError) {
        $(root, '#stages').hidden = true;
        $(root, '#pw-form').hidden = false;
        $(root, '#pw-error').textContent = err.message;
        pwInput.focus();
        return;
      }
      dialog.close();
      let msg = errorMessage(err);
      if (err instanceof ApiError && err.code === 'NULLIFIER_USED') msg = 'A ballot from you is already counted in this poll. Each person votes once.';
      if (err instanceof NotEligibleError) msg = 'You are not on the voter list for this poll. The list was locked when the poll opened.';
      $(root, '#ballot-error').textContent = msg;
    }
  });

  $(root, '#close-poll')?.addEventListener('click', async () => {
    await ctx.api.closePoll(p.id);
    ctx.go(`results-${p.id}`);
  });
}

function receiptBlock(p, nullifier) {
  return `
    <div class="receipt">
      <div class="stamp" aria-hidden="true">Counted</div>
      <h2>Your ballot is in</h2>
      <p>Your receipt code is <code>${esc(fingerprint(nullifier))}</code>. It appears in the public ballot log, so you can check your ballot was counted. Only this browser knows the code is yours.</p>
      <a class="btn" href="#results-${p.id}">See the tally</a>
    </div>`;
}

/* ---------- Results ---------- */

async function results(root, route, ctx) {
  const [p, r] = await Promise.all([ctx.api.getPoll(route.id), ctx.api.getResults(route.id)]);
  const mine = votedReceipt(p.id)?.nullifier;
  const max = Math.max(1, ...r.counts);
  const turnout = p.memberCount ? Math.round((r.total / p.memberCount) * 100) : 0;
  const top = Math.max(...r.counts);

  root.innerHTML = `
    <section class="results">
      <header>
        <div class="ballot-meta">${statusChip(p.status)}<span>${esc(plural(r.total, 'ballot'))} from ${esc(plural(p.memberCount, 'eligible voter'))} (${turnout}% turnout)</span></div>
        <h1>${esc(p.title)}</h1>
        ${p.status === 'open' ? '<p class="hint">Voting is still open. These numbers will change.</p>' : ''}
      </header>
      <div class="bars">
        ${p.options.map((o, i) => {
          const pct = r.total ? Math.round((r.counts[i] / r.total) * 100) : 0;
          return `
          <div class="bar-row ${r.total && r.counts[i] === top ? 'lead' : ''}">
            <div class="bar-label"><span>${esc(o)}</span><span class="num">${r.counts[i]} · ${pct}%</span></div>
            <div class="bar-track"><span style="width:${(r.counts[i] / max) * 100}%"></span></div>
          </div>`;
        }).join('')}
      </div>
      ${p.status === 'open' && !mine ? `<a class="btn btn-primary" href="#poll-${p.id}">Vote in this poll</a>` : ''}
    </section>
    <section class="log narrow-wide">
      <h2>Public ballot log</h2>
      <p class="hint">Each row is one accepted ballot. The code is its nullifier: proof that one eligible person voted once, with no link to who.</p>
      <div class="scroll">
        <table>
          <thead><tr><th>Receipt code</th><th>Choice</th></tr></thead>
          <tbody>${r.ballots.map((b) => `
            <tr class="${b.nullifier === mine ? 'mine' : ''}">
              <td><code>${esc(fingerprint(b.nullifier))}</code>${b.nullifier === mine ? ' <span class="chip chip-voted">yours</span>' : ''}</td>
              <td>${esc(p.options[b.choice])}</td>
            </tr>`).join('') || '<tr><td colspan="2" class="empty">No ballots yet.</td></tr>'}
          </tbody>
        </table>
      </div>
    </section>`;
}

/* ---------- My key ---------- */

async function key(root, _route, ctx) {
  const pk = keystore.getPublicKey();
  const server = ctx.state.me?.pubkey;
  const matches = pk && server && pk === server;

  root.innerHTML = `
    <section class="narrow">
      <h1>My voting key</h1>
      <div class="card key-card">
        ${pk ? `
          <dl class="facts">
            <div><dt>Fingerprint</dt><dd><code>${esc(fingerprint(pk))}</code></dd></div>
            <div><dt>Created</dt><dd>${esc(new Date(keystore.getCreatedAt()).toLocaleDateString())}</dd></div>
            <div><dt>Account</dt><dd>${esc(ctx.state.me?.email || '')}</dd></div>
            <div><dt>Status</dt><dd>${matches ? 'Registered, ready to vote' : server ? 'Does not match your account’s key' : 'Not registered yet'}</dd></div>
          </dl>
          <p class="hint">Stored in this browser, encrypted with AES-256-GCM. Your password never leaves this device.</p>
          <div class="row-actions">
            <button class="btn" id="copy-backup">Copy backup</button>
            <button class="btn btn-danger" id="remove">Remove from this browser</button>
          </div>
          <textarea id="backup-fallback" class="mono" rows="4" hidden readonly></textarea>
          <p class="hint" id="key-status" role="status"></p>
          <div id="confirm-remove" class="notice danger" hidden>
            <p><strong>Remove the key from this browser?</strong> Without a backup you will not be able to vote in polls that already include you.</p>
            <div class="row-actions">
              <button class="btn" id="cancel-remove">Keep it</button>
              <button class="btn btn-danger" id="really-remove">Remove key</button>
            </div>
          </div>`
        : '<p>No voting key in this browser.</p>'}
      </div>
      <h2>Restore from a backup</h2>
      <div class="card">${restoreForm('import')}</div>
      <p class="aside"><button class="btn btn-link" id="sign-out">Sign out</button></p>
    </section>`;

  $(root, '#copy-backup')?.addEventListener('click', async () => {
    const ok = await copyText(keystore.exportBackup(), $(root, '#backup-fallback'));
    $(root, '#key-status').textContent = ok ? 'Backup copied.' : 'Copy the text above.';
  });
  $(root, '#remove')?.addEventListener('click', () => { $(root, '#confirm-remove').hidden = false; });
  $(root, '#cancel-remove')?.addEventListener('click', () => { $(root, '#confirm-remove').hidden = true; });
  $(root, '#really-remove')?.addEventListener('click', () => { keystore.deleteIdentity(); key(root, _route, ctx); });
  bindRestore(root, ctx, 'import');
  $(root, '#sign-out').addEventListener('click', async () => {
    await ctx.api.logout();
    await ctx.refreshMe();
    ctx.go('signin');
  });
}

/* ---------- How it works ---------- */

async function how(root) {
  root.innerHTML = `
    <section class="narrow how">
      <h1>How your vote stays anonymous</h1>
      <p class="lede">Three steps, all done by your browser. The cryptography runs on your own computer, so your secret key never travels anywhere.</p>
      <ol class="how-steps">
        <li>
          <h3>You get a secret key</h3>
          <p>Your browser makes a random secret and locks it with your password. Only a scrambled public version, called a public key, is sent to the server along with your email. That is how the server knows you are a real Davidson person with one key.</p>
        </li>
        <li>
          <h3>Each poll has a locked voter list</h3>
          <p>When a poll opens, every eligible public key goes into a Merkle tree, and its single summary number, the root, is published. The list cannot change after that.</p>
        </li>
        <li>
          <h3>You prove, without saying who you are</h3>
          <p>Your browser builds a zero-knowledge proof: “my key is somewhere in this list, and here is my one-time code for this poll.” The server checks the proof and the code. The same person always produces the same code for the same poll, so a second ballot is refused. The code cannot be traced back to a key.</p>
        </li>
      </ol>
      <div class="notice">
        <strong>What this does not hide.</strong> The server knows who registered, and could see the network address a ballot came from. For a class project we trust the site’s own code; a real election would publish it for review.
      </div>
    </section>`;
}

async function notFound(root) {
  root.innerHTML = '<section class="narrow card"><h1>Page not found</h1><p><a href="#home">Back to polls</a></p></section>';
}

export const views = { signin, setup, home, new: create, poll, results, key, how, notFound };
