'use strict';

const $ = id => document.getElementById(id);
const fmt = new Intl.DateTimeFormat('en-GB', {timeStyle:'medium', hour12:false});
const clock = unix => fmt.format(new Date(unix * 1000));
const call = command => JSON.parse(window.demoCall(JSON.stringify(command)));
let ready = false, expires = 0, limit = 3, selected = '', profiles = [], timer;
let displayedInterval = null;
const utc = unix => new Date(unix * 1000).toISOString().slice(11,19);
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
    label.append(node('b', '', p.label), node('small', '', hashLabels[p.algorithm] + ' · Created ' + clock(p.created)));
    btn.append(node('span', 'avatar', p.name[0].toUpperCase()), label,
      node('span', 'badge ' + p.status, p.status), icon('right'));
    btn.addEventListener('click', () => openProfile(p.id));
    list.append(btn);
  }
}

// All displayed values come from the same Go calculation as verification.
// Only the clock and countdown change inside a 30-second interval.
const stepSeconds = 30;
const bytes = hex => hex.match(/../g);
const digits = new Intl.NumberFormat('en-US');
const put = (id, text) => { $(id).textContent = String(text); };
function clearWindow() {
  displayedInterval = null;
  for (const id of ['expected','window-state','seconds','window-time','unix','interval',
    'secret-key','key-size','time-input','step-number','algorithm','counter','digest','offset-note',
    'selected-bytes','decimal','final-code']) put(id, '');
  $('ring').setAttribute('stroke-dasharray', '0 30');
}
function showCalculation(w) {
  const digest = bytes(w.digestHex);
  const last = w.digestHex.slice(-1);
  const cells = digest.map((byte,i) => {
    const picked = i >= w.offset && i < w.offset + 4;
    const cell = node('span', picked ? 'picked' : '', byte);
    cell.title = 'Byte ' + i + (picked ? ' (selected)' : '');
    if (i === digest.length-1) {
      cell.textContent = byte[0];
      cell.append(node('mark', '', last));
    }
    return cell;
  });
  $('digest').replaceChildren(...cells);
  put('counter', bytes(w.counterHex).join(' '));
  $('offset-note').replaceChildren(
    'The last four bits (hex ', node('mark', '', last), ') give offset ',
    node('b', '', w.offset), '. Counting from 0, take bytes ',
    node('b','',w.offset + ' to ' + (w.offset + 3)), '.'
  );
  put('selected-bytes',digest.slice(w.offset,w.offset+4).join(' '));
  put('decimal',digits.format(w.value));
  put('final-code',w.code);
}
function updateWindow() {
  const p = current();
  if (!p || p.status === 'disabled') return;
  const r = send({op:'window',id:p.id});
  if (!r) return;
  const w = r.window;
  if (!w) return fail();
  const left = stepSeconds - r.now % stepSeconds;
  put('seconds',left);
  $('ring').setAttribute('stroke-dasharray',left+' '+stepSeconds);
  put('unix',r.now);
  put('time-input',r.now);
  if (displayedInterval === w.interval) return;
  if (displayedInterval !== null) notify($('decision'));
  displayedInterval = w.interval;
  const start = w.interval * stepSeconds;
  put('window-time',utc(start) + ' – ' + utc(start+stepSeconds-1) + ' UTC');
  put('interval',w.interval);
  put('step-number',w.interval);
  put('secret-key',w.secret);
  put('key-size','(' + w.keyBits + ' bits, Base32)');
  put('algorithm','HMAC-'+hashLabels[p.algorithm]);
  $('expected').replaceChildren(node('span','',w.code.slice(0,3)),node('span','',w.code.slice(3)));
  const status = w.used ? 'Used' : w.blocked ? 'Blocked' : 'Unused';
  put('window-state', status);
  $('window-state').className = status.toLowerCase();
  $('window-state').title = w.used ? 'Already accepted in this interval.' : w.blocked
    ? 'A newer interval was accepted. Wait for a fresh interval.' : 'Viewing the code does not use it.';
  showCalculation(w);
}
function render() {
  const p = current();
  const pending = p?.status === 'pending';
  const disabled = p?.status === 'disabled';
  const enrolled = p && !pending;
  if (!pending) clearSetup();
  clearWindow();
  $('workspace').className = 'layout ' + (!p ? 'home' : pending ? 'setup' : disabled ? 'locked' : 'inspect');
  $('welcome').hidden = $('new-profile').hidden = !!p;
  $('backline').hidden = $('verification').hidden = $('live').hidden = !p;
  $('link-device').hidden = !pending;
  $('profiles').hidden = pending;
  $('add').hidden = $('remove').hidden = !enrolled;
  $('back').querySelector('span').textContent = pending ? 'Cancel registration' : 'All profiles';
  $('math').hidden = $('live-reading').hidden = $('window-state').hidden = !p || disabled;
  $('disabled-message').hidden = !disabled;
  $('verify').hidden = $('compare').hidden = disabled;
  put('verification-heading',disabled ? 'Verification disabled' : pending ? 'Compare or register' : 'Test verification');
  put('verify-button',pending ? 'Verify & register' : 'Verify code');
  put('compare',pending
    ? 'Compare the expected code with your phone. Enter it below only if you want to register the profile.'
    : 'Compare the two codes by eye, or submit a code to mark it used. Try it again to see a replay rejected.');
  const hash = p ? hashLabels[p.algorithm] : '';
  put('scan-help',!pending ? '' : p.algorithm === 'SHA1'
    ? 'In Microsoft Authenticator, choose Other account. You can also scan this QR code with Google Authenticator or another app that supports HMAC-SHA-1.'
    : 'In Google Authenticator, choose Scan a QR code. You can also use another app that supports HMAC-SHA-256.');
  put('manual-help',pending
    ? 'Use ' + p.label + ' as the account name. Choose time-based codes. This profile uses ' + hash + ', six digits and a 30-second interval.' +
      (p.algorithm === 'SHA256' ? ' If you cannot select SHA-256 manually, scan the QR code instead.' : '') : '');
  put('current',p?.label || '');
  put('status',p?.status || '');
  $('status').className = 'badge ' + (p?.status || '');
  put('failures',p ? p.failures + ' of ' + limit : '');
  $('dots').replaceChildren(...Array.from({length:limit},(_,i)=>node('i',i < p?.failures ? 'failed' : '')));
  put('rule','A code can be used once. ' + limit + ' consecutive failures, including replays, disable this profile. A successful check resets the count.');
  put('create-error','');
  showProfiles();
  updateWindow();
}

function updateClock() {
  if (!ready) return false;
  const now = Math.floor(Date.now() / 1000);
  const expired = expires && (now >= expires || now < expires - 3600);
  if (expired) {
    const state = call({op:'state'});
    toHome(state, 'Hourly reset complete. All profiles and keys have cleared.');
  }
  const left = Math.max(0, expires - now);
  const pad = n => String(n).padStart(2, '0');
  $('remaining').textContent = pad(Math.floor(left / 60)) + ':' + pad(left % 60);
  return !expired;
}

function toHome(r, message = '') {
  expires = r.expires;
  limit = r.failureLimit || limit;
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
    // Remove a pending profile if its secret key never reached the screen.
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
  $('digits').value = '';
  $('bytes').open = true;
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
  $('bytes').open = true;
  render();
  if (selected !== r.id || !ready) return;
  $('secret').textContent = r.secret;
  try {
    qrCode(r.uri);
    $('qr-box').hidden = false;
  } catch {
    $('qr-box').hidden = true;
    $('manual').open = true;
    notify($('decision'), 'QR unavailable. Enter the secret key manually.', false);
  }
  $('current').focus({preventScroll:true});
  window.scrollTo(0,0);
});

$('verify').addEventListener('submit', event => {
  event.preventDefault();
  const r = send({op:'verify',id:selected,code:$('digits').value});
  $('digits').value = '';
  if (!r) return;
  render();
  if (!current()) return;
  let msg = r.message;
  if (r.result === 'replay') msg = 'Replay rejected. ' + msg;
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
  if (updateClock()) updateWindow();
  if (!ready) return;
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
  const response = await fetch('./demo.wasm?v=6');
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
