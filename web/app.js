'use strict';

const $ = id => document.getElementById(id);
const names = ['Key setup', 'Key access', 'Calculation', 'Time input', 'Submission',
  'Validity window', 'Failed attempts', 'Single use'];
const sections = ['3.1.4.2', '3.1.4.2', '3.1.4.1', '3.1.4.1',
  '3.1.4.2', '3.1.4.2', '3.2.2', '3.1.4.2'];
const fmt = new Intl.DateTimeFormat('en-GB', {timeStyle:'medium', hour12:false});
const clock = unix => fmt.format(new Date(unix * 1000));
const call = command => JSON.parse(window.demoCall(JSON.stringify(command)));
let ready = false, expires = 0, selected = '', profiles = [], timer;
const current = () => profiles.find(p => p.id === selected);
const hashLabels = {SHA1:'SHA-1', SHA256:'SHA-256'};

function node(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}
function icon(name) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  const use = document.createElementNS(ns, 'use');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  use.setAttribute('href', '#' + name);
  svg.append(use);
  return svg;
}
function notify(el, text = '', ok = true) {
  el.className = text ? (ok ? 'notice' : 'notice error') : '';
  el.textContent = text;
}
function clearSetup() {
  $('secret').textContent = '';
  $('qr').width = 300; // Reset the drawing buffer, including the encoded key.
  $('manual').open = false;
  $('digits').value = '';
}
function qrCode(uri) {
  const qr = qrcode(0, 'M');
  qr.addData(uri, 'Byte');
  qr.make();
  const n = qr.getModuleCount();
  const canvas = $('qr');
  const cell = 8;
  canvas.width = canvas.height = (n + 8) * cell;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#071a2b';
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      if (qr.isDark(y, x)) ctx.fillRect((x + 4) * cell, (y + 4) * cell, cell, cell);
    }
  }
}

function showProfiles() {
  const list = $('profile-list');
  list.replaceChildren();
  const registered = profiles.filter(p => p.status !== 'pending');
  $('count').textContent = registered.length;
  $('empty').hidden = registered.length !== 0;
  for (const p of registered) {
    const btn = node('button', 'entry');
    if (p.id === selected) btn.setAttribute('aria-current', 'true');
    const label = node('span', 'entry-name');
    label.append(node('b', '', p.label), node('small', '', hashLabels[p.algorithm] + ' · ' + clock(p.created) + ' · ' + p.events.length + ' events'));
    btn.append(node('span', 'avatar', p.name[0].toUpperCase()), label,
      node('span', 'badge ' + p.status, p.status), icon('right'));
    btn.addEventListener('click', () => openProfile(p.id));
    list.append(btn);
  }
}

function showHistory() {
  const p = current();
  if (!p) return;
  const filter = Number($('filter').value);
  const events = p.events.filter(e => !filter || e.check === filter);
  if ($('order').value === 'new') events.reverse();
  $('event-count').textContent = events.length;
  const list = $('timeline');
  list.replaceChildren();
  if (!events.length) list.append(node('p', 'empty-log', 'No events for this check yet.'));
  for (const [index, e] of events.entries()) {
    const item = node('details', 'event ' + e.outcome);
    const row = node('summary');
    const dot = node('span', 'signal');
    dot.append(icon(e.outcome === 'pass' ? 'check' : 'info'));
    const label = node('span', 'event-name');
    label.append(node('b', '', e.title), node('small', '', 'Check ' + e.check + '  \u00b7  ' + names[e.check-1]));
    const time = node('time', '', clock(e.at));
    time.dateTime = new Date(e.at * 1000).toISOString();
    row.append(dot, label, time, icon('right'));
    const body = node('div', 'detail');
    body.append(node('p', '', e.detail));
    const meta = node('dl');
    for (const [key, value] of [['Unix time',e.at], ['Interval',e.interval], ['Key reference',p.keyId],
      ['NIST 800-63B-4','\u00a7' + sections[e.check-1]]]) {
      meta.append(node('dt', '', key), node('dd', '', value));
    }
    body.append(meta);
    item.append(row, body);
    item.open = index === 0;
    list.append(item);
  }
}

function render() {
  const p = current();
  const pending = p?.status === 'pending';
  const enrolled = p && !pending;
  if (!pending) clearSetup();
  $('workspace').className = 'layout ' + (!p ? 'home' : pending ? 'setup' : 'inspect');
  $('welcome').hidden = $('new-profile').hidden = !!p;
  $('backline').hidden = $('verification').hidden = !p;
  $('link-device').hidden = !pending;
  $('profiles').hidden = pending;
  $('remove').hidden = $('meta').hidden = $('history').hidden = $('add').hidden = !enrolled;
  $('back').querySelector('span').textContent = pending ? 'Cancel registration' : 'All profiles';
  $('verify').hidden = p?.status === 'disabled';
  $('verify-button').textContent = pending ? 'Verify & register' : 'Verify code';
  const hash = p ? hashLabels[p.algorithm] : '';
  $('setup-algorithm').textContent = pending ? 'HMAC-' + hash : '';
  $('registered-algorithm').textContent = enrolled ? 'HMAC-' + hash : '';
  $('scan-help').textContent = !pending ? '' : p.algorithm === 'SHA1'
    ? 'In Microsoft Authenticator, tap +, choose Other account and scan this QR code.'
    : 'Scan this QR code with an authenticator that supports SHA-256, or use the simulator to follow the video.';
  $('manual-help').textContent = pending
    ? 'Use ' + p.label + ' as the account name. Choose time-based mode and ' + hash + ' if your app asks.' : '';
  $('code-help').textContent = pending
    ? 'Use the code for ' + p.label + ' in Harbor Pay Demo. Five consecutive failures disable this profile.'
    : 'To see a replay rejected, try the same code twice. Wait for the next interval for a fresh code.';
  $('filter').value = '0';
  $('event-count').textContent = '';
  $('timeline').replaceChildren();
  $('current').textContent = p?.label || '';
  $('initial').textContent = p?.name[0].toUpperCase() || '';
  $('status').textContent = p?.status || '';
  $('status').className = 'badge ' + (p?.status || '');
  $('ref').textContent = p?.keyId || '';
  $('created').textContent = p ? clock(p.created) : '';
  $('failures').textContent = p ? p.failures + ' of 5' : '';
  $('create-error').textContent = '';
  showProfiles();
  if (enrolled) showHistory();
}

function updateClock() {
  if (!ready) return false;
  const now = Math.floor(Date.now() / 1000);
  const expired = expires && (now >= expires || now < expires - 3600);
  if (expired) {
    const state = call({op:'state'});
    toHome(state, 'Hourly reset complete. All demo profiles and activity have cleared.');
  }
  const left = Math.max(0, expires - now);
  const pad = n => String(n).padStart(2, '0');
  $('remaining').textContent = pad(Math.floor(left / 60)) + ':' + pad(left % 60);
  const seconds = 30 - now % 30;
  $('seconds').textContent = seconds + 's';
  $('ring').setAttribute('stroke-dasharray', seconds + ' 30');
  return !expired;
}

function toHome(r, message = '') {
  expires = r.expires;
  profiles = r.profiles;
  selected = '';
  $('alias').value = '';
  if ($('confirm').open) $('confirm').close();
  notify($('global'), message);
  notify($('decision'));
  render();
}
function send(cmd) {
  if (!updateClock()) return;
  const r = call(cmd);
  if (r.expires !== expires || r.result === 'missing') {
    // A click can straddle the boundary between the UI clock and Go's guard.
    // Never leave a new pending profile whose setup key wasn't displayed.
    const state = r.result === 'created' ? call({op:'remove',id:r.id}) : r;
    toHome(state, 'Your last session ended. Start a new registration.');
    return;
  }
  // Keep only non-secret profile metadata. Never retain whole replies.
  profiles = r.profiles;
  return r;
}
function openProfile(id) {
  if (!updateClock()) return;
  selected = id;
  notify($('global'));
  const disabled = current()?.status === 'disabled';
  notify($('decision'), disabled ? 'This profile is disabled. Remove it to register again.' : '', false);
  render();
  $('current').focus({preventScroll:true});
  window.scrollTo(0,0);
}
function back() {
  const r = send(current()?.status === 'pending' ? {op:'remove',id:selected} : {op:'state'});
  if (r) {
    toHome(r);
    $('alias').focus({preventScroll:true});
    window.scrollTo(0,0);
  }
}

$('create').addEventListener('submit', event => {
  event.preventDefault();
  const algorithm = $('create').elements.namedItem('algorithm').value;
  const r = send({op:'create',name:$('alias').value.trim(),algorithm});
  if (!r) return;
  if (!r.ok) {
    $('create-error').textContent = r.message;
    return;
  }
  selected = r.id;
  $('alias').value = '';
  clearSetup();
  notify($('global'));
  notify($('decision'));
  render();
  $('secret').textContent = r.secret;
  try {
    qrCode(r.uri);
    $('qr-box').hidden = false;
  } catch {
    $('qr-box').hidden = true;
    $('manual').open = true;
    notify($('decision'), 'QR unavailable. Enter the key manually or try the simulator.', false);
  }
  $('link-title').focus({preventScroll:true});
  window.scrollTo(0,0);
});

$('simulator').addEventListener('click', () => {
  const r = send({op:'code',id:selected});
  if (!r) return;
  if (!r.ok) return notify($('decision'), r.message, false);
  $('digits').value = r.code;
  $('digits').focus();
  notify($('decision'), 'Simulator code filled. Verify it to run the checks.');
});

$('verify').addEventListener('submit', event => {
  event.preventDefault();
  const r = send({op:'verify',id:selected,code:$('digits').value});
  $('digits').value = '';
  if (!r) return;
  render();
  let msg = r.message;
  if (r.result === 'replay') msg = 'Replay rejected. ' + msg;
  if (current()?.status === 'pending' && !r.ok) msg += ' ' + current().failures + ' of 5 failures.';
  notify($('decision'), msg, r.ok);
  if (r.result === 'enrolled' || r.result === 'disabled') {
    $('current').focus({preventScroll:true});
    window.scrollTo(0,0);
  }
});

$('back').onclick = $('add').onclick = back;
$('remove').onclick = () => { if (updateClock()) $('confirm').showModal(); };
$('keep').onclick = () => $('confirm').close();
$('delete').onclick = () => {
  const r = send({op:'remove',id:selected});
  if (r) {
    toHome(r, r.message);
    window.scrollTo(0,0);
  }
};
names.forEach((name, i) => $('filter').add(new Option((i+1) + '. ' + name, i+1)));
$('filter').onchange = $('order').onchange = showHistory;

function fail() {
  clearTimeout(timer);
  ready = false;
  toHome({profiles:[],expires:0});
  $('create-button').disabled = true;
  notify($('global'), 'The demo could not start. Open the hosted site over HTTPS or localhost, then reload.', false);
}
function tick() {
  clearTimeout(timer);
  if (!ready) return;
  updateClock();
  timer = setTimeout(tick, 1005 - Date.now() % 1000);
}
window.addEventListener('pagehide', () => {
  clearTimeout(timer);
  if (ready) toHome(call({op:'reset'}));
});
window.addEventListener('pageshow', tick);
window.addEventListener('focus', tick);
document.addEventListener('visibilitychange', tick);

async function start() {
  const go = new Go();
  const response = await fetch('./demo.wasm?v=2');
  if (!response.ok) throw new Error('Wasm unavailable');
  const {instance} = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
  go.run(instance).catch(fail);
  const r = call({op:'state'});
  ready = true;
  toHome(r);
  $('create-button').disabled = false;
  tick();
}
start().catch(fail);
