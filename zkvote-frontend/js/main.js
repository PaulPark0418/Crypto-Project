// App entry: header, routing and the guards that decide which page you see.
// Routes use plain hash names: #home, #signin, #setup, #new, #poll-3, #results-3, #key, #how

import { CONFIG } from './config.js';
import { api } from './api-client.js';
import * as keystore from './crypto/keystore.js';
import { views } from './views.js';
import { esc, errorMessage } from './ui.js';

const app = document.getElementById('app');
const nav = document.getElementById('nav');
const state = { me: null };

async function refreshMe() {
  try {
    state.me = await api.me();
  } catch (err) {
    if (err.status === 401) state.me = null;
    else throw err;
  }
}

function go(name) {
  if (location.hash === '#' + name) route();
  else location.hash = name;
}

const ctx = { api, state, go, refreshMe };

function parseHash() {
  const h = location.hash.replace(/^#/, '') || 'home';
  const m = h.match(/^(poll|results)-(\d+)$/);
  return m ? { name: m[1], id: Number(m[2]) } : { name: h };
}

function renderNav(current) {
  const link = (href, label) =>
    `<a href="#${href}" ${current === href ? 'aria-current="page"' : ''}>${label}</a>`;
  nav.innerHTML = state.me
    ? `${link('home', 'Polls')}${link('new', 'New poll')}${link('key', 'My key')}${link('how', 'How it works')}
       <span class="nav-user">${esc(state.me.email)}</span>`
    : `${link('how', 'How it works')}${link('signin', 'Sign in')}`;
}

async function route() {
  const r = parseHash();
  const open = ['how', 'signin'];
  if (!state.me && !open.includes(r.name)) return go('signin');
  if (state.me && r.name === 'signin') return go('home');
  const ready = keystore.hasIdentity() && state.me?.pubkey;
  if (state.me && !ready && !['setup', 'key', 'how'].includes(r.name)) return go('setup');

  renderNav(r.name);
  app.innerHTML = '<p class="loading">Loading…</p>';
  try {
    await (views[r.name] || views.notFound)(app, r, ctx);
  } catch (err) {
    app.innerHTML = `<section class="narrow card"><h1>Something went wrong</h1><p>${esc(errorMessage(err))}</p><p><a href="#home">Back to polls</a></p></section>`;
  }
  window.scrollTo(0, 0);
}

function demoBanner() {
  if (!CONFIG.DEMO) return;
  const bar = document.getElementById('demo-bar');
  bar.hidden = false;
  bar.querySelector('#demo-reset').addEventListener('click', async () => {
    api.reset();
    keystore.deleteIdentity();
    try { localStorage.removeItem('zkvote.voted.v1'); } catch { /* ignore */ }
    await refreshMe();
    go('signin');
  });
}

window.addEventListener('hashchange', route);
demoBanner();
refreshMe().then(route, (err) => {
  app.innerHTML = `<section class="narrow card"><h1>Can’t reach the server</h1><p>${esc(errorMessage(err))}</p></section>`;
});
