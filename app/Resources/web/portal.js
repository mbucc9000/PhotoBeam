/* PhotoBeam web portal: a phone page. Built first for Safari on a current iPhone, Android Chrome next; on a computer
   it is the same layout, bigger. Plain ES2017, no frameworks, no external requests (see DESIGN.md section 7). */
(function () {
'use strict';

var ZIP_MAX = 5000;
var UPLOAD_EXTS = ['jpg', 'jpeg', 'png', 'gif', 'mov', 'mp4', 'm4v'];
var PHOTO_EXTS = ['jpg', 'jpeg', 'png', 'gif'];
var MAX_UPLOAD = 4 * 1024 * 1024 * 1024;   // the iPhone's limit for one file
var MAX_PHOTO = 64 * 1024 * 1024;          // a photo is saved in one piece, so it has its own limit
var MSG_TOO_BIG = "Files over 4 GB can't be sent.";
var MSG_PHOTO_BIG = "Photos over 64 MB can't be added.";
var POLL_MS = 3000;
var THUMB_MAX = 6;
var HEAD_H = 36;     // .day-head height in portal.css
var DAY_PAD = 10;    // .day padding-bottom in portal.css
var GAP = 2;         // between tiles
var ELLIPSIS = '\u2026';
var FRAME_KEEP_MS = 15 * 60000;       // a download frame stays this long (the iPhone may take a while to start a ZIP)
var PENDING_KEEP_MS = 3 * 86400000;   // a download the iPhone never reported as finished is forgotten after this
var DEL_MAX = 5000;                   // ids in one POST /api/delete
var DEL_GIVE_UP_MS = 2 * 60000;       // a delete poll that keeps failing this long stops
var SHARE_MAX_FILES = 50;             // one share sheet holds at most this many files...
var SHARE_MAX_BYTES = 200 * 1000 * 1000;   // ...or about this many bytes
var IS_ANDROID = /Android/i.test(navigator.userAgent || '');

function $(id) { return document.getElementById(id); }

// ------------------------------------------------------------------ preferences
function pref(key, def) {
  try { var v = localStorage.getItem('pb.' + key); return v === null ? def : v; } catch (e) { return def; }
}
function setPref(key, v) {
  try { localStorage.setItem('pb.' + key, String(v)); } catch (e) { /* private mode */ }
}
function clamp(v, lo, hi) { return Math.min(hi, Math.max(lo, v)); }

// ------------------------------------------------------------------ state
var S = {
  screen: 'boot',
  hello: null,
  deviceId: '',
  deviceName: '',             // /api/hello "device": "Taylor's iPod", "iPod touch", "Taylor's iPhone"...
  uploads: false,
  access: 'unknown',
  lib: null,                 // { version, albums, items }
  version: -1,
  cameraRoll: new Set(),
  hasRoll: false,            // the library has a real Camera Roll album (only its items can be deleted)
  albumId: pref('album', 'camera-roll'),
  order: pref('order', 'newest') === 'oldest' ? 'oldest' : 'newest',
  t: 120,                    // tile size in CSS px
  g: GAP,
  cols: 3,
  view: [],
  index: new Map(),          // id -> position in view
  loc: new Map(),            // id -> { gi, i }
  groups: [],                // { key, ids, sec, grid, h }
  mounts: new Map(),         // id -> tile element (kept across renders so loaded thumbs stay)
  select: false,             // select mode
  sel: new Set(),
  anchor: null,
  focus: null,
  dragEnded: 0,
  imported: new Set(),       // saved on this device (per iPhone, in this browser)
  pending: new Map(),        // download job id -> { ids, t }: sent to the browser, not yet reported finished
  marked: new Map(),         // job id -> ids it marked imported before the iPhone could confirm (undone on an error page)
  jobsListed: undefined,     // does /api/status list finished downloads ("done")? unknown until the first answer
  netFails: 0,
  lost: false,
  pollTimer: 0,
  polling: false,
  libLoading: false,
  libAgain: false,
  libRetry: 0,
  pairSeq: 0,
  pairCode: '',              // the code the iPhone's alert shows for this device's request
  pairConflicts: 0,          // pair requests the iPhone turned away because it no longer asks (409)
  v: null,                   // the viewer: { list, i, mode, seq, timer, ptr, anim, dl }
  jobs: [],
  streams: 0,                // transfers holding a connection (thumbs back off)
  upChain: Promise.resolve(),
  uploadedSince: 0,          // uploads finished since the last library load (their new items aren't "new" here)
  deletes: false,            // the iPhone's "Allow Deleting" setting (/api/hello and /api/status "deletes")
  del: null,                 // the delete flow: { stage, ids, seq, request, total }
  delSeq: 0,
  offer: null,               // the "delete what you saved?" banner: { ids }
  sheet: null,               // the open sheet: { kind, onCancel }
  share: null,               // the share sheet flow
  shareOk: undefined,        // can this browser share files (and so save them to Photos)? asked once
  touch: false,              // a phone or tablet (coarse pointer)
  tls: null,                 // /api/tls answer
  tlsState: 'unknown',       // secure | trusted | untrusted | coming | unknown
  hintWanted: false
};

// ------------------------------------------------------------------ small helpers
function esc(s) {
  return String(s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
function plural(n, one, many) { return n.toLocaleString() + ' ' + (n === 1 ? one : (many || one + 's')); }
function fmtBytes(n) {
  if (!(n > 0)) return '0 KB';
  if (n < 999.5) return Math.round(n) + ' bytes';   // speeds are fractions
  var units = ['KB', 'MB', 'GB', 'TB'];
  var v = n / 1000, i = 0;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  var s = v < 100 ? v.toFixed(1) : String(Math.round(v));
  if (s.slice(-2) === '.0') s = s.slice(0, -2);
  return s + ' ' + units[i];
}
function fmtDur(sec) {
  sec = Math.max(0, Math.round(Number(sec) || 0));
  var h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  var ss = (s < 10 ? '0' : '') + s;
  return h ? h + ':' + (m < 10 ? '0' : '') + m + ':' + ss : m + ':' + ss;
}
function fmtEta(sec) {
  if (!isFinite(sec) || sec < 0) return '';
  if (sec < 5) return 'almost done';
  if (sec < 60) return 'about ' + Math.max(5, Math.round(sec / 5) * 5) + ' seconds left';
  if (sec < 3600) { var m = Math.round(sec / 60); return 'about ' + m + (m === 1 ? ' minute left' : ' minutes left'); }
  var h = Math.round(sec / 360) / 10;
  return 'about ' + h + (h === 1 ? ' hour left' : ' hours left');
}
function ymd(ms) {
  var d = new Date(ms);
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}
function dayLabel(key) {
  var p = key.split('-').map(Number);
  var date = new Date(p[0], p[1] - 1, p[2]);
  var now = new Date();
  var today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  var diff = Math.round((today - date) / 86400000);
  if (diff === 0) return 'Today';
  if (diff === 1) return 'Yesterday';
  var opts = { weekday: 'long', month: 'long', day: 'numeric' };
  if (p[0] !== today.getFullYear()) opts.year = 'numeric';
  return date.toLocaleDateString(undefined, opts);
}
function fmtWhen(ms) {
  return new Date(ms).toLocaleString(undefined, { month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit' });
}
function fmtLong(ms) {
  return new Date(ms).toLocaleString(undefined, {
    weekday: 'long', month: 'long', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit' });
}
function extOf(name) {
  var i = name.lastIndexOf('.');
  return i > 0 ? name.slice(i + 1).toLowerCase() : '';
}
function countText(ids) {
  var p = 0, v = 0, items = S.lib.items;
  for (var k = 0; k < ids.length; k++) { if (items[ids[k]].video) v++; else p++; }
  if (p && v) return plural(p, 'photo') + ', ' + plural(v, 'video');
  if (v) return plural(v, 'video');
  return plural(p, 'photo');
}
function sumSize(ids) {
  var t = 0, items = S.lib.items;
  for (var k = 0; k < ids.length; k++) { var it = items[ids[k]]; if (it) t += it.size || 0; }
  return t;
}
function computerName() {
  var ua = navigator.userAgent || '';
  var b = 'A browser';
  if (/Edg\//.test(ua)) b = 'Edge';
  else if (/OPR\//.test(ua)) b = 'Opera';
  else if (/Firefox\//.test(ua)) b = 'Firefox';
  else if (/Chrome\//.test(ua)) b = 'Chrome';
  else if (/Safari\//.test(ua)) b = 'Safari';
  var os = '';
  if (/Windows/.test(ua)) os = 'Windows';
  else if (/iPhone/.test(ua)) os = 'iPhone';
  else if (/iPad/.test(ua)) os = 'iPad';
  else if (/Macintosh|Mac OS X/.test(ua)) os = 'Mac';
  else if (/CrOS/.test(ua)) os = 'Chromebook';
  else if (/Android/.test(ua)) os = 'Android';
  else if (/Linux/.test(ua)) os = 'Linux';
  return os ? b + ' on ' + os : b;
}

// ------------------------------------------------------------------ talking to the iPhone
function HttpError(status, msg, body) {
  this.status = status;
  this.message = msg || ('PhotoBeam answered with error ' + status + '.');
  this.body = body || {};
}
function NetError() { this.net = true; this.message = "Can't reach " + otherName() + '.'; }

function api(path, opt) {
  opt = opt || {};
  var ctrl = new AbortController();
  var timer = setTimeout(function () { ctrl.abort(); }, opt.timeout || 15000);
  var init = { method: opt.method || 'GET', credentials: 'same-origin', cache: 'no-store', signal: ctrl.signal, headers: {} };
  if (opt.json !== undefined) {
    init.body = JSON.stringify(opt.json);
    init.headers['Content-Type'] = 'application/json';
  }
  if (init.method !== 'GET') init.headers['X-PhotoBeam'] = '1';
  var status = 0;
  return fetch(path, init).then(function (res) {
    status = res.status;
    return res.text().then(function (text) { return { res: res, text: text }; });
  }).then(function (r) {
    clearTimeout(timer);
    netOk();
    var body = null;
    try { body = r.text ? JSON.parse(r.text) : null; } catch (e) { body = null; }
    if (!r.res.ok) {
      if (status === 401 && !opt.noAuthRedirect) needAuth();
      throw new HttpError(status, body && body.error, body);
    }
    return body;
  }, function () {
    clearTimeout(timer);
    netFailed();
    throw new NetError();
  });
}

function netFailed() {
  S.netFails++;
  if (S.netFails >= 2) setLost(true);
}
function netOk() {
  S.netFails = 0;
  if (S.lost) setLost(false);
}
function setLost(on) {
  if (S.lost === on) return;
  S.lost = on;
  $('lost').hidden = !on;
  if (!on) {
    S.version = -1;   // the library may have changed (or the app restarted) meanwhile: the next poll reloads it
    pollSoon(50);
    retryThumbs();
  }
}

// ------------------------------------------------------------------ status polling
function pollSoon(ms) {
  clearTimeout(S.pollTimer);
  S.pollTimer = setTimeout(poll, ms === undefined ? (document.hidden && !S.lost ? 10000 : POLL_MS) : ms);
}
function poll() {
  if (S.screen === 'pair' || S.screen === 'boot') return;
  if (S.polling) { pollSoon(); return; }
  S.polling = true;
  api('/api/status', { timeout: 10000 }).then(function (s) {
    applyJobs(s);
    applyStatus(s);
  }, function (e) {
    if (e.status === 403 && e.body && e.body.access) applyStatus({ access: e.body.access });
  }).then(function () {
    S.polling = false;
    pollSoon();
  });
}
function applyStatus(s) {
  if (!s) return;
  if (typeof s.uploads === 'boolean') setUploads(s.uploads);
  if (typeof s.version === 'number') setDeletes(s.deletes === true);   // a full answer: no "deletes" means no deleting
  if (s.access) {
    var was = S.access;
    S.access = s.access;
    if (was !== 'allowed' && s.access === 'allowed' && S.lib) retryThumbs();
  }
  if (S.screen === 'pair' || S.screen === 'boot') return;
  if (S.access === 'denied') { showAccess('denied'); return; }
  if (S.access === 'unknown' && !S.lib) { showAccess('asking'); return; }
  if (S.screen !== 'app') setScreen('app');
  if (typeof s.version === 'number') {
    if (s.version === 0 && !S.lib) tableMsg('preparing');
    else if (s.version !== S.version) loadLibrary();
  } else if (!S.lib) {
    loadLibrary();
  }
}
function setUploads(on) {
  if (S.uploads === on) return;
  S.uploads = on;
  $('btn-add').hidden = !on;
}
function setDeletes(on) {
  if (S.deletes === on) return;
  S.deletes = on;
  if (!on) {
    hideOffer();
    if (S.del && S.del.stage === 'confirm') closeDelete();
  }
  updateToolbar();
}

// ------------------------------------------------------------------ screens
function setScreen(s) {
  S.screen = s;
  document.body.dataset.screen = s;
  $('app').setAttribute('aria-hidden', s === 'app' ? 'false' : 'true');
  if (s === 'app' && S.hintWanted) wantHint();
}
function setPhoneAlert(title, left, right, text) {
  $('ios-alert-title').textContent = title;
  $('ios-alert-text').textContent = text || '';
  $('ios-alert-text').hidden = !text;
  var b = document.querySelectorAll('#ios-alert .ios-btn');
  b[0].textContent = left;
  b[1].textContent = right;
}
function setCard(state, title, text, waitText, retry) {
  document.body.dataset.pair = state;
  $('card-title').textContent = title;
  $('card-text').textContent = text || '\u00a0';
  $('card-wait-text').textContent = waitText || '';
  $('card-wait').hidden = !waitText;
  $('card-retry').hidden = !retry;
  $('pair-code').hidden = !(state === 'waiting' && S.pairCode);
}

// The pairing code: plain digits, one box each.
function setPairCode(code) {
  S.pairCode = /^[0-9]{3,8}$/.test(code || '') ? code : '';
  var box = $('pair-code');
  box.textContent = '';
  S.pairCode.split('').forEach(function (ch) {
    var d = document.createElement('span');
    d.className = 'code-digit';
    d.textContent = ch;
    box.appendChild(d);
  });
  box.setAttribute('aria-label', S.pairCode ? 'Code ' + S.pairCode.split('').join(' ') : '');
  box.title = S.pairCode ? 'Code ' + S.pairCode : '';
}

function boot() {
  absorbCarry();
  bindUI();
  setScreen('boot');
  setCard('connecting', 'Connecting to PhotoBeam', '', 'Connecting' + ELLIPSIS, false);
  connect();
  checkSecure();
}
function connect() {
  return api('/api/hello', { timeout: 10000, noAuthRedirect: true }).then(function (h) {
    applyHello(h);
    var justPaired = S.justPaired;
    S.justPaired = false;
    if (h.auth === 'needed' && justPaired) {
      // allowed, but the browser didn't keep the cookie: don't keep asking the iPhone
      setScreen('pair');
      setCard('error', "Can't connect", "This browser didn't keep the connection. Allow cookies for this page, then try again.",
        '', true);
    } else if (h.auth === 'needed') {
      startPairing();
    } else {
      enterApp();
    }
  }, function (e) {
    return sleep(e.net ? 3000 : 5000).then(connect);
  });
}
function applyHello(h) {
  S.hello = h;
  S.deviceName = String(h.device || '');
  // a computer that isn't connected yet isn't told the device id (or the model, iOS version and settings)
  var id = h.deviceId || (h.auth === 'ok' ? 'default' : '');
  if (id && id !== S.deviceId) {
    S.deviceId = id;
    loadImported();
    loadPending();
  }
  setUploads(!!h.uploads);
  setDeletes(h.deletes === true);
  S.access = h.access || 'unknown';
  document.title = S.deviceName ? S.deviceName + ' - PhotoBeam' : 'PhotoBeam';
  $('lost-title').textContent = "Can't reach " + otherName();
  updateBadge();
}
function updateBadge() { renderTitle(); }
function enterApp() {
  S.pairConflicts = 0;
  if (S.access === 'denied') showAccess('denied');
  else if (S.access === 'unknown' && !S.lib) showAccess('asking');
  else {
    setScreen('app');
    loadLibrary();
  }
  pollSoon();
}
function showAccess(kind) {
  closeViewer();
  closeSheet();
  setScreen('access');
  if (kind === 'denied') {
    setCard('access', "PhotoBeam can't see the photos",
      "PhotoBeam isn't allowed to see the photos. On " + otherName() + ': Settings > Privacy > Photos.',
      'Waiting for access' + ELLIPSIS, false);
  } else {
    setPhoneAlert('"Save Photos" Would Like to Access Your Photos', "Don't Allow", 'OK');
    setCard('waiting', 'Check ' + otherName(), 'Tap OK on ' + otherName() + ' so PhotoBeam can see the photos.',
      'Waiting' + ELLIPSIS, false);
  }
}

// ------------------------------------------------------------------ pairing
function needAuth() {
  if (S.screen === 'pair') return;
  closeViewer();
  closeDelete();
  shareStop();
  closeSheet();
  hideOffer();
  startPairing();
}
function startPairing() {
  var seq = ++S.pairSeq;
  clearTimeout(S.pollTimer);
  setScreen('pair');
  var name = computerName();
  setPairCode('');
  setPhoneAlert('Allow "' + name + '"?', "Don't Allow", 'Allow');
  setCard('asking', 'Connect to ' + otherName(), 'Tap Allow on ' + otherName() + ' to connect.',
    'Asking' + ELLIPSIS, false);
  api('/api/pair', { method: 'POST', json: { computer: name }, noAuthRedirect: true }).then(function (r) {
    if (seq !== S.pairSeq) return;
    if (!r || !r.request) throw new HttpError(500, cap(otherName()) + " didn't answer.");
    setPairCode(r.code);
    if (S.pairCode) {
      setPhoneAlert('Allow "' + name + '"?', "Don't Allow", 'Allow', 'Its screen shows code ' + S.pairCode + '.');
      setCard('waiting', 'Connect to ' + otherName(), 'Make sure ' + otherName() + ' shows the same code, then tap Allow.',
        'Waiting' + ELLIPSIS, false);
    } else {
      setCard('waiting', 'Connect to ' + otherName(), 'Tap Allow on ' + otherName() + ' to connect.',
        'Waiting' + ELLIPSIS, false);
    }
    pairPoll(r.request, seq);
  }, function (e) {
    if (seq !== S.pairSeq) return;
    if (e.net) { sleep(3000).then(function () { if (seq === S.pairSeq) startPairing(); }); return; }
    if (e.status === 409) {
      // the iPhone stopped asking before connecting: nothing to pair, just connect (gently, should it keep saying so)
      S.pairSeq++;
      setScreen('boot');
      setCard('connecting', 'Connecting to PhotoBeam', '', 'Connecting' + ELLIPSIS, false);
      sleep(S.pairConflicts++ ? 3000 : 0).then(connect);
      return;
    }
    setCard('error', "Can't connect", e.message, '', true);
  });
}
function pairPoll(id, seq) {
  api('/api/pair/' + encodeURIComponent(id), { timeout: 35000, noAuthRedirect: true }).then(function (r) {
    if (seq !== S.pairSeq) return;
    var st = r && r.state;
    if (st === 'pending') { pairPoll(id, seq); return; }
    if (st === 'allowed') {
      setCard('allowed', 'Connected', 'Loading your photos' + ELLIPSIS, '', false);
      sleep(900).then(function () {
        if (seq !== S.pairSeq) return;
        S.pairSeq++;
        S.justPaired = true;
        setScreen('boot');
        connect();
      });
      return;
    }
    if (st === 'denied') { setCard('denied', 'Not allowed', cap(otherName()) + " didn't allow this device.", '', true); return; }
    setCard('expired', 'No answer', cap(otherName()) + " didn't answer in time. Try again, then tap Allow on it.", '', true);
  }, function (e) {
    if (seq !== S.pairSeq) return;
    if (e.net) { sleep(3000).then(function () { if (seq === S.pairSeq) pairPoll(id, seq); }); return; }
    setCard('error', "Can't connect", e.message, '', true);
  });
}

// ------------------------------------------------------------------ library
function loadLibrary() {
  if (S.libLoading) { S.libAgain = true; return; }
  S.libLoading = true;
  clearTimeout(S.libRetry);
  if (!S.lib) tableMsg('loading');
  api('/api/library', { timeout: 120000 }).then(function (lib) {
    ingest(lib || {});
  }, function (e) {
    if (e.status === 403 && e.body && e.body.access === 'denied') { S.access = 'denied'; showAccess('denied'); return; }
    if (e.status === 503 || e.status === 504 || e.status === 409) {
      if (!S.lib) tableMsg('preparing');
      S.libRetry = setTimeout(loadLibrary, 1500);
      return;
    }
    if (!e.net && e.status !== 401 && !S.lib) tableMsg('error', e.message);
  }).then(function () {
    S.libLoading = false;
    if (S.libAgain) { S.libAgain = false; loadLibrary(); }
  });
}
function ingest(lib) {
  var items = lib.items || {};
  Object.keys(items).forEach(function (id) {
    var it = items[id];
    it.id = id;
    it.name = String(it.name || 'file');
    it.video = it.type === 'video';
    it.date = Number(it.date) || 0;
    it.size = Number(it.size) || 0;
    it.w = Number(it.w) || 0;
    it.h = Number(it.h) || 0;
    it.dur = Number(it.dur) || 0;
    it.rev = Number(it.rev) || 0;
  });
  var albums = (lib.albums || []).map(function (a) {
    return {
      id: String(a.id), name: String(a.name || ''), kind: String(a.kind || 'album'),
      items: (a.items || []).filter(function (id) { return items[id]; })
    };
  });
  var hadLib = !!S.lib;
  var oldRoll = S.cameraRoll;
  S.lib = { version: lib.version, albums: albums, items: items };
  S.version = lib.version;
  var roll = albums.filter(function (a) { return a.kind === 'camera-roll'; })[0];
  S.cameraRoll = new Set(roll ? roll.items : Object.keys(items));
  S.hasRoll = !!roll;
  if (hadLib && S.uploadedSince > 0) {
    var arrived = Array.from(S.cameraRoll).filter(function (id) { return !oldRoll.has(id); });
    arrived.sort(function (a, b) { return items[b].date - items[a].date; });
    arrived = arrived.slice(0, S.uploadedSince);
    S.uploadedSince -= arrived.length;
    markImported(arrived);
  }
  if (!albums.some(function (a) { return a.id === S.albumId; })) S.albumId = albums.length ? albums[0].id : 'camera-roll';
  var keep = new Set();
  S.sel.forEach(function (id) { if (items[id]) keep.add(id); });
  S.sel = keep;
  if (S.anchor && !items[S.anchor]) S.anchor = null;
  if (S.focus && !items[S.focus]) S.focus = null;
  viewerPrune(function (id) { return !!items[id]; });
  renderSources();
  renderView(true);
  updateBadge();
  retryThumbs();
  refreshOffer();
}
// Items the iPhone deleted leave the page at once (the library reload that follows confirms it).
function dropItems(ids) {
  if (!S.lib || !ids.length) return;
  var items = S.lib.items;
  var gone = new Set();
  ids.forEach(function (id) { if (items[id]) { gone.add(id); delete items[id]; } });
  if (!gone.size) return;
  S.lib.albums.forEach(function (a) { a.items = a.items.filter(function (id) { return !gone.has(id); }); });
  gone.forEach(function (id) { S.cameraRoll.delete(id); S.sel.delete(id); S.imported.delete(id); });
  saveImported();
  if (S.anchor && gone.has(S.anchor)) S.anchor = null;
  if (S.focus && gone.has(S.focus)) S.focus = null;
  viewerPrune(function (id) { return !gone.has(id); });
  renderSources();
  renderView(true);
  updateBadge();
  refreshOffer();
}
function currentAlbum() {
  if (!S.lib) return null;
  var a = S.lib.albums.filter(function (x) { return x.id === S.albumId; })[0];
  return a || S.lib.albums[0] || null;
}
function iconFor(kind) {
  return kind === 'camera-roll' ? 'i-camera' : kind === 'library' ? 'i-photos' : kind === 'photo-stream' ? 'i-stream' : 'i-album';
}
function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
// Both devices are iPhones now: the one with PhotoBeam goes by its own name when it has one.
// The device with PhotoBeam (an iPhone or an iPod touch) goes by its own name; a bare model name gets "the".
function otherName() {
  var n = S.deviceName;
  if (!n) return 'the device with PhotoBeam';
  return /^(iPhone|iPod|iPod touch|iPad)$/i.test(n) ? 'the ' + n : n;
}
function hereName() { return S.touch ? 'this phone' : 'this computer'; }

function renderSources() {
  renderTitle();
  if (S.sheet && S.sheet.kind === 'albums') albumSheet();
}
function renderTitle() {
  var a = currentAlbum();
  $('album-title').textContent = a ? a.name : 'Photos';
  var n = S.lib ? Object.keys(S.lib.items).length : 0;
  $('title-sub').textContent = (S.deviceName || 'PhotoBeam') + (S.lib ? ', ' + plural(n, 'item') : '');
  $('album-btn').setAttribute('aria-label', (a ? a.name : 'Photos') + '. Choose an album.');
}
function albumSheet() {
  if (!S.lib) return;
  var rows = [];
  function add(list, head) {
    if (!list.length) return;
    rows.push({ head: head });
    list.forEach(function (a) {
      rows.push({ icon: iconFor(a.kind), label: a.name, count: a.items.length, on: a.id === S.albumId,
        fn: function () { closeSheet(); chooseAlbum(a.id); } });
    });
  }
  add(S.lib.albums.filter(function (a) { return a.kind !== 'album'; }), 'Library');
  add(S.lib.albums.filter(function (a) { return a.kind === 'album'; }), 'Albums');
  openSheet({ kind: 'albums', rows: rows, cancel: 'Cancel' });
}
function chooseAlbum(id) {
  if (!S.lib || id === S.albumId) return;
  S.albumId = id;
  setPref('album', id);
  S.anchor = null;
  setSel(new Set());
  renderSources();
  renderView(false);
}

// Thumbnails and previews are cached for a year, so their address changes when the picture can have changed: an
// edit on the iPhone keeps the id but moves the item's "rev".
function imgKey(it) { return '?v=' + it.rev + '-' + it.w + 'x' + it.h; }
function thumbUrl(it) { return '/api/thumb/' + encodeURIComponent(it.id) + imgKey(it); }
function previewUrl(it) { return '/api/preview/' + encodeURIComponent(it.id) + imgKey(it); }
function originalUrl(it, inline) { return '/api/original/' + encodeURIComponent(it.id) + (inline ? '?inline=1' : ''); }
function mountFor(id) {
  var it = S.lib.items[id];
  var sig = it.name + '|' + it.w + '|' + it.h + '|' + it.type + '|' + it.dur + '|' + it.rev;
  var m = S.mounts.get(id);
  if (m && m._sig === sig) return m;
  if (m) thumbIO.unobserve(m);
  m = document.createElement('div');
  m.className = 'tile';
  m.dataset.id = id;
  m.title = it.name + '\n' + fmtWhen(it.date);
  m.innerHTML = '<img alt="" draggable="false">' +
    (it.video ? '<span class="dur"><svg><use href="#i-play"/></svg>' + fmtDur(it.dur) + '</span>' : '') +
    '<span class="new"></span><span class="chk"></span>';
  m._sig = sig;
  m._state = 0;
  m._vis = false;
  m._retried = false;
  S.mounts.set(id, m);
  thumbIO.observe(m);
  return m;
}
function renderView(keep) {
  var anchor = keep ? scrollAnchor() : null;
  var items = S.lib.items;
  var album = currentAlbum();
  var ids = album ? album.items.slice() : [];
  var pos = new Map();
  ids.forEach(function (id, i) { pos.set(id, i); });
  ids.sort(function (a, b) { return (items[a].date - items[b].date) || (pos.get(a) - pos.get(b)); });
  if (S.order === 'newest') ids.reverse();
  S.view = ids;
  S.index = new Map();
  S.loc = new Map();
  var groups = [], cur = null;
  ids.forEach(function (id, i) {
    S.index.set(id, i);
    var k = ymd(items[id].date);
    if (!cur || cur.key !== k) { cur = { key: k, ids: [] }; groups.push(cur); }
    S.loc.set(id, { gi: groups.length - 1, i: cur.ids.length });
    cur.ids.push(id);
  });
  // the selection only holds what is shown (items can leave this album when the library changes)
  var keepSel = new Set();
  S.sel.forEach(function (id) { if (S.index.has(id)) keepSel.add(id); });
  S.sel = keepSel;
  if (S.anchor && !S.index.has(S.anchor)) S.anchor = null;
  var frag = document.createDocumentFragment();
  groups.forEach(function (g) {
    var sec = document.createElement('section');
    sec.className = 'day';
    sec.dataset.key = g.key;
    sec.innerHTML = '<header class="day-head"><span class="day-title">' + esc(dayLabel(g.key)) +
      '</span><span class="day-meta">' + esc(countText(g.ids)) + '</span><button type="button" class="day-pick">Select</button></header>';
    var grid = document.createElement('div');
    grid.className = 'grid';
    g.ids.forEach(function (id) { grid.appendChild(mountFor(id)); });
    sec.appendChild(grid);
    g.sec = sec;
    g.grid = grid;
    frag.appendChild(sec);
  });
  S.mounts.forEach(function (m, id) {
    if (!items[id]) { thumbIO.unobserve(m); S.mounts.delete(id); }
  });
  var days = $('days');
  days.textContent = '';
  days.appendChild(frag);
  S.groups = groups;
  layoutGroups();
  ids.forEach(function (id) {
    var m = S.mounts.get(id);
    m.classList.toggle('sel', S.sel.has(id));
    m.classList.toggle('isnew', isNew(id));
  });
  if (!ids.length) tableMsg('empty'); else tableMsg(null);
  if (anchor && anchor.id) restoreAnchor(anchor);
  else if (!keep) window.scrollTo(0, 0);
  updateToolbar();
  updateStatusbar();
}
// 3 columns on a phone held upright, 4 on its side, more on wide screens; square tiles, 2 px apart, edge to edge
function columnsFor(w) {
  if (w < 560) return 3;
  if (window.innerHeight < 560 && w < 1000) return 4;
  return Math.max(4, Math.min(12, Math.round(w / 170)));
}
function layoutGroups() {
  var days = $('days');
  var w = days.clientWidth;
  if (!w) return;
  var g = S.g, cols = columnsFor(w);
  var t = Math.floor((w - (cols - 1) * g) / cols * 100) / 100;
  S.t = t;
  S.cols = cols;
  days.style.setProperty('--t', t + 'px');
  days.style.setProperty('--g', g + 'px');
  days.style.setProperty('--cols', String(cols));
  S.groups.forEach(function (gr) {
    var rows = Math.ceil(gr.ids.length / cols);
    var gh = rows * t + (rows - 1) * g;
    gr.h = HEAD_H + gh + DAY_PAD;
    gr.grid.style.height = gh + 'px';
    gr.sec.style.height = gr.h + 'px';
    gr.sec.style.containIntrinsicSize = 'auto ' + gr.h + 'px';
  });
}
// geometry in page coordinates (the page itself scrolls, so Safari can tuck its bars away)
function topInset() { return $('topbar').offsetHeight; }
function daysTop() { return $('days').getBoundingClientRect().top + window.scrollY; }
function itemTop(id) {
  var l = S.loc.get(id);
  if (!l) return 0;
  var gr = S.groups[l.gi];
  return daysTop() + gr.sec.offsetTop + HEAD_H + Math.floor(l.i / S.cols) * (S.t + S.g);
}
function scrollAnchor() {
  var top = window.scrollY + topInset();
  var base = daysTop();
  for (var k = 0; k < S.groups.length; k++) {
    var gr = S.groups[k];
    var t = base + gr.sec.offsetTop;
    if (t + gr.h > top) {
      var r = Math.max(0, Math.floor((top - t - HEAD_H) / (S.t + S.g)));
      var id = gr.ids[Math.min(gr.ids.length - 1, r * S.cols)];
      return { id: id, off: itemTop(id) - window.scrollY };
    }
  }
  return { id: null, off: 0 };
}
function restoreAnchor(a) {
  if (!a.id || !S.loc.has(a.id)) return;
  window.scrollTo(0, Math.max(0, itemTop(a.id) - a.off));
}
function revealMount(id) {
  if (!S.loc.has(id)) return;
  var top = itemTop(id);
  var vt = window.scrollY + topInset() + HEAD_H;
  var vb = window.scrollY + window.innerHeight - (S.select ? 70 : 10);
  if (top < vt) window.scrollTo(0, top - topInset() - HEAD_H);
  else if (top + S.t > vb) window.scrollTo(0, top + S.t - window.innerHeight + (S.select ? 70 : 10));
}
function tableMsg(kind, text) {
  var box = $('table-msg');
  if (!kind) { box.hidden = true; return; }
  box.hidden = false;
  var spin = $('table-spin');
  var old = box.querySelector('.empty-mount');
  if (old) old.remove();
  spin.hidden = kind === 'empty' || kind === 'error';
  if (kind === 'empty') {
    var em = document.createElement('div');
    em.className = 'empty-mount';
    box.insertBefore(em, box.firstChild);
  }
  $('table-msg-text').textContent =
    kind === 'loading' ? 'Loading the photos' + ELLIPSIS :
    kind === 'preparing' ? 'Getting the photos ready' + ELLIPSIS :
    kind === 'empty' ? 'No photos or videos here yet.' :
    (text || 'Something went wrong.');
}

// ------------------------------------------------------------------ lazy thumbnails (at most 6 at a time)
var thumbQ = [];
var thumbBusy = 0;
var thumbIO = null;
function onThumbIntersect(entries) {
  entries.forEach(function (e) {
    var m = e.target;
    m._vis = e.isIntersecting;
    if (m._vis && !m._state) { m._state = 1; thumbQ.push(m); }
  });
  pumpThumbs();
}
function pumpThumbs() {
  var max = Math.max(3, THUMB_MAX - S.streams);
  while (thumbBusy < max && thumbQ.length) {
    var m = thumbQ.shift();
    if (!m.isConnected || !m._vis || m._state !== 1) { if (m._state === 1) m._state = 0; continue; }
    loadThumb(m);
  }
}
function loadThumb(m) {
  m._state = 2;
  thumbBusy++;
  var img = m.querySelector('img');
  var settled = false;
  function finish(ok) {
    if (settled) return;
    settled = true;
    thumbBusy--;
    img.onload = img.onerror = null;
    if (ok) {
      m._state = 3;
      img.classList.add('ok');
      m.classList.remove('broken');
    } else if (S.lost) {
      m._state = 0;   // the iPhone is away: keep the retry, retryThumbs() asks again when it is back
      img.removeAttribute('src');
    } else if (!m._retried) {
      m._retried = true;
      m._state = 0;
      img.removeAttribute('src');
      setTimeout(function () {
        if (m._vis && !m._state && m.isConnected) { m._state = 1; thumbQ.unshift(m); pumpThumbs(); }
      }, 1500);
    } else {
      m._state = 4;
      m.classList.add('broken');
    }
    pumpThumbs();
  }
  img.onload = function () { finish(true); };
  img.onerror = function () { finish(false); };
  var it = S.lib && S.lib.items[m.dataset.id];
  if (!it) { finish(false); return; }
  img.src = thumbUrl(it);
}
// thumbnails that failed (the iPhone was away, or this computer had to connect again) get another go
function retryThumbs() {
  S.mounts.forEach(function (m) {
    if (m._state === 4) {
      m._state = 0;
      m._retried = false;
      m.classList.remove('broken');
    }
    if (!m._state && m._vis && m.isConnected) { m._state = 1; thumbQ.push(m); }
  });
  pumpThumbs();
}

// ------------------------------------------------------------------ select mode
function setSel(next, anchor) {
  S.sel.forEach(function (id) { if (!next.has(id)) markSel(id, false); });
  next.forEach(function (id) { if (!S.sel.has(id)) markSel(id, true); });
  S.sel = next;
  if (anchor !== undefined) S.anchor = anchor;
  updateToolbar();
}
function markSel(id, on) {
  var m = S.mounts.get(id);
  if (m) m.classList.toggle('sel', on);
}
function selectedInView() {
  return S.view.filter(function (id) { return S.sel.has(id); });
}
function setSelecting(on) {
  if (S.select === on) return;
  S.select = on;
  document.body.classList.toggle('selecting', on);
  if (!on) setSel(new Set(), null);
  updateToolbar();
}
function allSelected() { return S.view.length > 0 && S.sel.size >= S.view.length; }
function selectAllToggle() {
  if (allSelected()) setSel(new Set(), null);
  else setSel(new Set(S.view), S.view[0]);
}
function toggleOne(id, e) {
  var next = new Set(S.sel);
  if (e && e.shiftKey && S.anchor && S.index.has(S.anchor)) {
    rangeIds(S.anchor, id).forEach(function (x) { next.add(x); });
  } else if (next.has(id)) next.delete(id);
  else next.add(id);
  setSel(next, id);
}
function selectDay(key) {
  var gr = S.groups.filter(function (g) { return g.key === key; })[0];
  if (!gr) return;
  var all = gr.ids.every(function (id) { return S.sel.has(id); });
  var next = new Set(S.sel);
  gr.ids.forEach(function (id) { if (all) next.delete(id); else next.add(id); });
  setSel(next, gr.ids[0]);
}
function rangeIds(a, b) {
  var i = S.index.get(a), j = S.index.get(b);
  if (i === undefined || j === undefined) return [b];
  if (i > j) { var t = i; i = j; j = t; }
  return S.view.slice(i, j + 1);
}

// Drag across tiles to select a run of them, like Photos: a sideways start makes it a selection drag (it may then go
// up or down, and the page scrolls near the edges); an up or down start stays an ordinary scroll.
var drag = null;
function tileAt(x, y) {
  var el = document.elementFromPoint(x, y);
  var t = el && el.closest ? el.closest('.tile') : null;
  return t ? t.dataset.id : null;
}
function onGridDown(e) {
  if (!S.select || !e.isPrimary || (e.pointerType === 'mouse' && e.button !== 0)) return;
  var t = e.target.closest('.tile');
  if (!t) return;
  drag = { id: t.dataset.id, x: e.clientX, y: e.clientY, cx: e.clientX, cy: e.clientY, on: false,
    add: !S.sel.has(t.dataset.id), base: null, pid: e.pointerId, raf: 0, last: null };
}
function onGridMove(e) {
  if (!drag || e.pointerId !== drag.pid) return;
  drag.cx = e.clientX;
  drag.cy = e.clientY;
  if (!drag.on) {
    var dx = Math.abs(e.clientX - drag.x), dy = Math.abs(e.clientY - drag.y);
    if (dx < 8 && dy < 8) return;
    if (dy > dx && e.pointerType !== 'mouse') { drag = null; return; }   // a scroll
    drag.on = true;
    drag.base = new Set(S.sel);
    drag.raf = requestAnimationFrame(dragAuto);
  }
  dragUpdate();
}
function dragUpdate() {
  var id = tileAt(drag.cx, drag.cy);
  if (!id || id === drag.last) return;
  drag.last = id;
  var next = new Set(drag.base);
  rangeIds(drag.id, id).forEach(function (x) { if (drag.add) next.add(x); else next.delete(x); });
  setSel(next, drag.id);
}
function dragAuto() {
  if (!drag || !drag.on) return;
  drag.raf = requestAnimationFrame(dragAuto);
  var top = topInset() + HEAD_H + 10, bot = window.innerHeight - 80;
  var d = 0;
  if (drag.cy < top) d = -Math.min(22, (top - drag.cy) / 3 + 3);
  else if (drag.cy > bot) d = Math.min(22, (drag.cy - bot) / 3 + 3);
  if (d) {
    var before = window.scrollY;
    window.scrollBy(0, d);
    if (window.scrollY !== before) { drag.last = null; dragUpdate(); }
  }
}
function onGridUp(e) {
  if (!drag || e.pointerId !== drag.pid) return;
  if (drag.on) S.dragEnded = Date.now();
  cancelAnimationFrame(drag.raf);
  drag = null;
}

// ------------------------------------------------------------------ bars
function isNew(id) { return S.cameraRoll.has(id) && !S.imported.has(id); }
function newIds() {
  if (!S.lib) return [];
  var items = S.lib.items;
  var out = [];
  S.cameraRoll.forEach(function (id) { if (!S.imported.has(id) && items[id]) out.push(id); });
  out.sort(function (a, b) { return items[a].date - items[b].date; });
  return out;
}
function updateToolbar() {
  var n = S.sel.size;
  $('btn-select').textContent = S.select ? 'Done' : 'Select';
  $('btn-select').disabled = !S.lib;
  $('sel-title').textContent = n ? (n === 1 ? '1 item selected' : n.toLocaleString() + ' items selected') : 'Choose photos';
  $('sel-all').textContent = allSelected() ? 'Deselect All' : 'Select All';
  $('sel-all').disabled = !S.view.length;
  // the big button: "Save Photos", or in select mode what it saves ("Save 3 Photos", "Save 5 Items")
  var big = $('save-big');
  big.disabled = !S.lib || !S.view.length;
  big.classList.toggle('off', S.select && !n);
  $('save-big-label').textContent = S.select && n ? saveLabel(Array.from(S.sel)) : 'Save Photos';
  var dels = S.deletes && S.lib && n ? deletable(Array.from(S.sel)) : [];
  $('sel-delete').hidden = !S.deletes;
  $('sel-delete').disabled = !dels.length;
  updateDayPicks();
}
function saveLabel(ids) {
  var v = 0, items = S.lib.items;
  ids.forEach(function (id) { if (items[id] && items[id].video) v++; });
  var p = ids.length - v;
  var n = ids.length.toLocaleString();
  if (!v) return 'Save ' + n + (p === 1 ? ' Photo' : ' Photos');
  if (!p) return 'Save ' + n + (v === 1 ? ' Video' : ' Videos');
  return 'Save ' + n + ' Items';
}
function onSaveBig() {
  if (!S.lib) return;
  if (S.select) {
    if (S.sel.size) saveItems(selectedInView());
    else toast('Tap the photos you want, then tap Save.', 3500);
    return;
  }
  saveSheet();
}
// What to save, for someone who just wants their photos: the new ones, a few chosen ones, or this whole album.
var EVERYTHING_MAX = 3000;    // above this, "Save Everything" isn't offered (choose, or save what's new)
function saveSheet() {
  var fresh = newIds();
  var album = currentAlbum();
  var all = S.view.slice();
  var acts = [], notes = [];
  if (fresh.length) acts.push({ label: 'Save All New (' + fresh.length.toLocaleString() + ')', style: 'solid',
    fn: function () { saveItems(fresh); } });
  acts.push({ label: 'Choose Photos', style: fresh.length ? 'main' : 'solid', fn: function () {
    setSelecting(true);
    toast('Tap the photos you want, then tap Save.', 4000);
  } });
  if (album && all.length && all.length <= EVERYTHING_MAX) {
    var bytes = sumSize(all);
    acts.push({ label: 'Save Everything in ' + album.name + ' (' + all.length.toLocaleString() + ')',
      fn: function () { saveItems(all); } });
    if (all.length > 200 || bytes > 1e9) {
      notes.push('Everything in ' + album.name + ' is ' + plural(all.length, 'item') + (bytes ? ', ' + fmtBytes(bytes) : '') +
        '. That takes a while.');
    }
  }
  var text = fresh.length ?
    countText(fresh) + ' from the Camera Roll ' + (fresh.length === 1 ? "isn't" : "aren't") + ' on ' + hereName() + ' yet.' :
    'Everything in the Camera Roll is on ' + hereName() + ' already.';
  openSheet({ kind: 'savemenu', icon: 'down', title: 'Save Photos', text: text, notes: notes, actions: acts, cancel: 'Cancel' });
}
function updateDayPicks() {
  if (!S.select) return;
  S.groups.forEach(function (gr) {
    var b = gr.sec.querySelector('.day-pick');
    var lbl = gr.ids.every(function (id) { return S.sel.has(id); }) ? 'Deselect' : 'Select';
    if (b && b.textContent !== lbl) b.textContent = lbl;
  });
}
function updateStatusbar() {
  var text = '';
  if (S.lib && S.view.length) {
    var all = sumSize(S.view);
    text = countText(S.view) + (all ? ', ' + fmtBytes(all) : '');
  }
  $('grid-foot').textContent = text;
}

// ------------------------------------------------------------------ imported (per iPhone, in this browser)
function importedKey() { return 'pb.imported.' + S.deviceId; }
function loadImported() {
  S.imported = new Set();
  try {
    var raw = localStorage.getItem(importedKey());
    if (raw) JSON.parse(raw).forEach(function (id) { S.imported.add(id); });
  } catch (e) { /* ignore */ }
}
var saveImportedTimer = 0;
// returns the ids that weren't imported before
function markImported(ids) {
  var changed = [];
  ids.forEach(function (id) {
    if (!S.imported.has(id)) {
      S.imported.add(id);
      changed.push(id);
      var m = S.mounts.get(id);
      if (m) m.classList.remove('isnew');
    }
  });
  if (!changed.length) return changed;
  updateToolbar();
  saveImported();
  return changed;
}
function unmarkImported(ids) {
  ids.forEach(function (id) {
    S.imported.delete(id);
    var m = S.mounts.get(id);
    if (m) m.classList.toggle('isnew', isNew(id));
  });
  updateToolbar();
  saveImported();
}
function saveImported() {
  clearTimeout(saveImportedTimer);
  saveImportedTimer = setTimeout(function () {
    try { localStorage.setItem(importedKey(), JSON.stringify(Array.from(S.imported))); } catch (e) { /* full */ }
  }, 400);
}

// ------------------------------------------------------------------ downloads
function zipName(ids) {
  var album = currentAlbum();
  if (album && album.kind === 'album' && ids.length === album.items.length) return album.name;
  var items = S.lib.items;
  var lo = Infinity, hi = -Infinity;
  ids.forEach(function (id) { var d = items[id].date; if (d < lo) lo = d; if (d > hi) hi = d; });
  var a = ymd(lo), b = ymd(hi);
  return a === b ? 'Photos ' + a : 'Photos ' + a + ' to ' + b;
}
// A download the browser saves (one original, or a ZIP) counts as imported only once the iPhone says it sent all
// of it: each one carries a random job id, and /api/status lists the jobs that finished ("done"). With an iPhone
// that doesn't list them, the items count as imported when the download starts (undone if an error page comes).
function newJobId() {
  var a = new Uint8Array(8);
  crypto.getRandomValues(a);
  return Array.prototype.map.call(a, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
}
function pendingKey() { return 'pb.pending.' + S.deviceId; }
function loadPending() {
  S.pending = new Map();
  S.marked = new Map();
  try {
    var raw = JSON.parse(localStorage.getItem(pendingKey()) || '{}');
    var now = Date.now();
    Object.keys(raw).forEach(function (job) {
      var p = raw[job];
      if (p && Array.isArray(p.ids) && now - p.t < PENDING_KEEP_MS) S.pending.set(job, { ids: p.ids, t: p.t });
    });
  } catch (e) { /* ignore */ }
}
function savePending() {
  try {
    if (!S.pending.size) { localStorage.removeItem(pendingKey()); return; }
    var o = {};
    S.pending.forEach(function (p, job) { o[job] = p; });
    localStorage.setItem(pendingKey(), JSON.stringify(o));
  } catch (e) { /* full */ }
}
function startJob(ids) {
  var job = newJobId();
  S.pending.set(job, { ids: ids.slice(), t: Date.now() });
  savePending();
  if (S.jobsListed === false) finishJob(job, true);
  return job;
}
function finishJob(job, unconfirmed) {
  var p = S.pending.get(job);
  if (!p) return;
  S.pending.delete(job);
  savePending();
  var changed = markImported(p.ids);
  if (unconfirmed && changed.length) S.marked.set(job, changed);
  if (!unconfirmed && p.ids.length > 1) offerDelete(p.ids);   // the iPhone says all of it arrived
}
function failJob(job) {
  if (S.pending.delete(job)) savePending();
  var m = S.marked.get(job);
  S.marked.delete(job);
  if (m) unmarkImported(m);
}
function applyJobs(s) {
  if (!s || typeof s.version !== 'number') return;
  S.jobsListed = Array.isArray(s.done);
  if (!S.pending.size) return;
  if (S.jobsListed) {
    s.done.forEach(function (job) { finishJob(String(job)); });
  } else {
    Array.from(S.pending.keys()).forEach(function (job) { finishJob(job, true); });
  }
}
function inFlight() {
  var out = new Set();
  S.pending.forEach(function (p) { p.ids.forEach(function (id) { out.add(id); }); });
  return out;
}

// Each download gets its own hidden frame, so a new one never cancels one the iPhone hasn't started sending yet.
// A frame only shows a page when the iPhone answered with an error instead of a file.
var frameSeq = 0;
function dlFrame(job, src) {
  var f = document.createElement('iframe');
  f.name = 'pb-dl-' + (++frameSeq);
  f.className = 'dl-frame';
  f.title = 'Download';
  f.tabIndex = -1;
  f.addEventListener('load', function () { onFrameLoad(f, job); });
  if (src) f.src = src;
  document.body.appendChild(f);
  f._timer = setTimeout(function () { dropFrame(f, job); }, FRAME_KEEP_MS);
  return f;
}
function dropFrame(f, job) {
  clearTimeout(f._timer);
  S.marked.delete(job);
  f.remove();
}
function onFrameLoad(f, job) {
  var doc = null;
  try { doc = f.contentDocument; } catch (e) { doc = null; }
  if (doc && doc.URL === 'about:blank') return;   // the empty frame itself, before the download starts
  var text = '';
  try { text = doc.body.textContent || ''; } catch (e) { text = ''; }
  var msg = "The download didn't start.";
  var auth = false;
  try {
    var j = JSON.parse(text);
    if (j.error) msg = j.error;
    auth = j.auth === 'needed';
  } catch (e) { /* not JSON */ }
  failJob(job);
  setTimeout(function () { dropFrame(f, job); }, 0);
  if (auth) { needAuth(); return; }
  showAlert("Couldn't download", msg);
}
// A download the browser can show: a hidden frame on a computer (an error page there is caught), a plain download
// link on a phone (iOS Safari asks "Download?" and puts the file in Files > Downloads; Android puts it in Downloads).
function startDownload(job, url) {
  if (!S.touch) { dlFrame(job, url); return; }
  var a = document.createElement('a');
  a.href = url;
  a.download = '';
  document.body.appendChild(a);
  a.click();
  a.remove();
}
function whereDownloadsGo() {
  return !S.touch ? 'Your browser shows the download.' : IS_ANDROID ? 'It goes to Downloads.' : 'It goes to Files > Downloads.';
}
function downloadOne(id) {
  var it = S.lib.items[id];
  if (!it) return;
  var job = startJob([id]);
  startDownload(job, '/api/original/' + encodeURIComponent(id) + '?job=' + job);
  toast('Downloading ' + it.name + (it.size ? ', ' + fmtBytes(it.size) : '') + '. ' + whereDownloadsGo(), 4000);
}
function downloadZip(ids) {
  var name = zipName(ids);
  var parts = [];
  for (var k = 0; k < ids.length; k += ZIP_MAX) parts.push(ids.slice(k, k + ZIP_MAX));
  sendZipPart(parts, 0, name);
}
// Browsers hold back a second download nobody tapped for, so each part of a big ZIP waits for its own tap.
function sendZipPart(parts, i, name) {
  var part = parts[i];
  var n = parts.length;
  var job = startJob(part);
  var form = $('zip-form');
  $('zip-ids').value = part.join(',');
  $('zip-name').value = n > 1 ? name + ' part ' + (i + 1) : name;
  $('zip-job').value = job;
  form.target = S.touch ? '_self' : dlFrame(job).name;   // on a phone the answer is a download, so the page stays
  form.submit();
  var bytes = sumSize(part);
  var what = plural(part.length, 'item') + (bytes ? ', ' + fmtBytes(bytes) : '');
  if (i + 1 < n) {
    showAlert('Part ' + (i + 1) + ' of ' + n + ' is on its way',
      'A ZIP holds up to ' + ZIP_MAX.toLocaleString() + ' items, so the rest come in ' +
      (n - i - 1 === 1 ? 'one more ZIP' : (n - i - 1) + ' more ZIPs') + '. Part ' + (i + 1) + ' has ' + what + '.',
      [{ label: 'Not Now' },
       { label: 'Download Part ' + (i + 2), main: true, fn: function () { sendZipPart(parts, i + 1, name); } }]);
  } else {
    toast('Making a ZIP of ' + what + '. ' + whereDownloadsGo(), 5000);
  }
}

// ------------------------------------------------------------------ saving to this device
// With the Web Share API for files (a secure context: HTTPS, or localhost) the originals go through the share
// sheet, where iOS offers "Save Images" into Photos. Without it (plain http, the usual case): one photo opens full
// size with a touch-and-hold tip, one video downloads to Files, several items get a choice of a ZIP or one at a time.
function canShareFiles() {
  if (S.shareOk !== undefined) return S.shareOk;
  var ok = false;
  try {
    if (pref('noshare', '') !== '1' && window.isSecureContext && typeof navigator.share === 'function' &&
        typeof navigator.canShare === 'function') {
      var f = new File([new Uint8Array([255, 216, 255, 224, 0, 16])], 'test.jpg', { type: 'image/jpeg' });
      ok = navigator.canShare({ files: [f] }) === true;
    }
  } catch (e) { ok = false; }
  S.shareOk = ok;
  return ok;
}
function saveItems(ids) {
  if (!S.lib) return;
  var items = S.lib.items;
  ids = ids.filter(function (id) { return items[id]; });
  if (!ids.length) return;
  if (canShareFiles()) { shareStart(ids); return; }
  if (ids.length === 1) {
    if (!S.touch) { downloadOne(ids[0]); return; }
    if (S.v && S.v.list[S.v.i] === ids[0]) { S.v.mode = 'one'; vInfo(); return; }
    openViewer(ids, 0, 'save');
    return;
  }
  var bytes = sumSize(ids);
  openSheet({
    kind: 'save', icon: 'down',
    title: 'Save ' + plural(ids.length, 'item') + (bytes ? ', ' + fmtBytes(bytes) : ''),
    text: !S.touch ? 'Download them as one ZIP file, or one at a time.' :
      IS_ANDROID ? 'A ZIP goes to Downloads. One at a time lets you save each photo to your gallery.' :
      'A ZIP goes to the Files app. One at a time lets you save each photo straight to Photos.',
    actions: [
      { label: 'Download as ZIP', style: 'solid', fn: function () { downloadZip(ids); setSelecting(false); } },
      { label: 'One at a Time', fn: function () { openViewer(ids, 0, 'save'); } }
    ].concat(setupAvailable() ? [{ label: 'Set Up Save to Photos', fn: function () { setupSheet(); } }] : []),
    cancel: 'Cancel'
  });
}
function saveNew() {
  var ids = newIds();
  if (!ids.length) return;
  var busy = inFlight();   // items of a download that hasn't finished stay new; send them again only if nothing else is new
  var fresh = ids.filter(function (id) { return !busy.has(id); });
  saveItems(fresh.length ? fresh : ids);
}
function guessType(it) {
  return { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', mov: 'video/quicktime',
    mp4: 'video/mp4', m4v: 'video/x-m4v' }[extOf(it.name)] || 'application/octet-stream';
}
// The share sheet saves a batch of files at a time: at most about 200 MB or 50 files per batch. Originals download
// 3 at a time (the device allows 12 connections per client; thumbnails use some). While one batch waits for its tap
// or sits in the share sheet, the next batch downloads. Files stay in memory for the batch being saved and at most
// the next one, and a Try Again (or saving the same items again) reuses them instead of downloading them again.
var SHARE_PARALLEL = 3;
var SHARE_RETRIES = 5;            // a file whose download fails is tried this many more times
var STALL_MS = 30000;             // a share download with no bytes for this long is cut and tried again
var blobCache = new Map();         // 'id|rev' -> File
function blobKey(it) { return it.id + '|' + it.rev; }
function shareBatches(ids) {
  var out = [], cur = [], bytes = 0, items = S.lib.items;
  ids.forEach(function (id) {
    var sz = items[id].size || 0;
    if (cur.length && (cur.length >= SHARE_MAX_FILES || bytes + sz > SHARE_MAX_BYTES)) { out.push(cur); cur = []; bytes = 0; }
    cur.push(id);
    bytes += sz;
  });
  if (cur.length) out.push(cur);
  return out;
}
// the ids allowed in memory now: the batch being saved and the next one
function shareWindow(F) {
  var w = new Set();
  F.batches.slice(F.bi, F.bi + 2).forEach(function (b) { b.forEach(function (id) { w.add(id); }); });
  return w;
}
function trimCache(F) {
  var items = S.lib.items, keep = new Set();
  shareWindow(F).forEach(function (id) { if (items[id]) keep.add(blobKey(items[id])); });
  Array.from(blobCache.keys()).forEach(function (k) { if (!keep.has(k)) blobCache.delete(k); });
}
function cachedFile(id) {
  var it = S.lib.items[id];
  return it ? blobCache.get(blobKey(it)) : null;
}
function batchReady(F, b) {
  return !!F.batches[b] && F.batches[b].every(function (id) { return cachedFile(id) || !S.lib.items[id]; });
}
function shareStart(ids) {
  shareStop();
  var items = S.lib.items;
  var F = S.share = {
    ids: ids, batches: shareBatches(ids), bi: 0, saved: [], state: 'fetching', ctrl: new AbortController(),
    next: 0, queue: [], active: 0, got: new Map(), tries: new Map(), failed: null, paintAt: 0, t0: Date.now(),
    total: ids.reduce(function (t, id) { return t + (items[id].size || 0); }, 0)
  };
  trimCache(F);
  // everything for the first batch is here already and this still runs from the tap: straight to the share sheet
  if (batchReady(F, 0)) { shareGo(F); sharePump(F); return; }
  shareProgressSheet(F);
  sharePump(F);
}
function shareStop() {
  var F = S.share;
  S.share = null;
  if (F && F.ctrl) F.ctrl.abort();
}
function shareLimit(F) {
  var n = 0;
  F.batches.slice(0, F.bi + 2).forEach(function (b) { n += b.length; });
  return n;
}
function sharePump(F) {
  if (S.share !== F || F.failed) return;
  var limit = shareLimit(F);
  while (F.active < SHARE_PARALLEL && (F.queue.length || F.next < limit)) {
    var id = F.queue.length ? F.queue.shift() : F.ids[F.next++];
    if (cachedFile(id) || !S.lib.items[id]) continue;
    shareFetchOne(F, id);
  }
}
function shareFetchOne(F, id) {
  var it = S.lib.items[id];
  F.active++;
  S.streams++;
  F.got.set(id, 0);
  // Its own abort, tied to the save's: a download that stops moving for STALL_MS is cut and tried again (the device
  // can restart, sleep or drop off Wi-Fi without the connection ever closing).
  var ctrl = new AbortController(), stalled = false, last = Date.now();
  var onStop = function () { ctrl.abort(); };
  F.ctrl.signal.addEventListener('abort', onStop);
  var watch = setInterval(function () {
    if (Date.now() - last > STALL_MS) { stalled = true; ctrl.abort(); }
  }, 2000);
  fetch(originalUrl(it, false), { credentials: 'same-origin', cache: 'no-store', signal: ctrl.signal })
    .then(function (res) {
      last = Date.now();
      if (!res.ok) {
        return res.text().then(function (t) {
          var msg = '';
          try { msg = JSON.parse(t).error; } catch (e) { msg = ''; }
          if (res.status === 401) needAuth();
          throw new HttpError(res.status, msg);
        });
      }
      netOk();
      var type = (res.headers.get('Content-Type') || '').split(';')[0].trim() || guessType(it);
      var want = Number(res.headers.get('Content-Length')) || it.size || 0;
      function whole(b) {   // a connection that ended early is a failed download, never a short file
        if (want && b.size !== want) { var e = new Error('cut short'); e.net = true; throw e; }
        return b;
      }
      if (!res.body || !res.body.getReader) {
        return res.blob().then(function (b) { F.got.set(id, b.size); return whole(b); });
      }
      var reader = res.body.getReader(), parts = [], n = 0;
      function pump() {
        return reader.read().then(function (r) {
          if (r.done) return whole(new Blob(parts, { type: type }));
          last = Date.now();
          parts.push(r.value);
          n += r.value.byteLength;
          F.got.set(id, n);
          sharePaint(F, false);
          return pump();
        });
      }
      return pump();
    }).then(function (blob) {
      if (S.share !== F) return;
      if (shareWindow(F).has(id)) {
        blobCache.set(blobKey(it), new File([blob], it.name, { type: blob.type || guessType(it), lastModified: it.date || Date.now() }));
      }
    }, function (e) {
      if (S.share !== F || (e && e.name === 'AbortError' && !stalled)) return;
      var tries = (F.tries.get(id) || 0) + 1;
      F.tries.set(id, tries);
      var again = tries <= SHARE_RETRIES && (stalled || e.net || e.name === 'TypeError' || !e.status || e.status >= 500);
      if (again) {
        F.got.set(id, 0);
        // 2, 4, 8, 15, 30 s: rides out the app restarting on the device (about 20 s)
        var wait = [2000, 4000, 8000, 15000, 30000][Math.min(tries - 1, 4)];
        setTimeout(function () { F.queue.push(id); sharePump(F); }, wait);
      } else {
        F.failed = { id: id, e: e };
      }
    }).then(function () {
      clearInterval(watch);
      F.ctrl.signal.removeEventListener('abort', onStop);
      F.active--;
      S.streams--;
      pumpThumbs();
      if (S.share !== F) return;
      shareFetched(F);
    });
}
function shareFetched(F) {
  if (F.failed) {
    if (F.active === 0) shareFetchError(F);
    return;
  }
  if (F.state === 'fetching' && batchReady(F, F.bi)) shareReady(F);
  else sharePaint(F, true);
  sharePump(F);
}
// "Getting photos ready: 12 of 40, 85 MB of 210 MB" over the whole save, not just one batch
function shareCounts(F) {
  var done = 0, bytes = 0, saved = F.saved.length;
  F.ids.forEach(function (id, i) {
    var f = i >= saved ? cachedFile(id) : null;
    if (i < saved || f) done++;
    if (F.got.has(id)) bytes += F.got.get(id);
    else if (f) bytes += f.size;      // kept from an earlier try
  });
  return { done: done, bytes: bytes };
}
function shareLine(F) {
  var c = shareCounts(F);
  return c.done.toLocaleString() + ' of ' + F.ids.length.toLocaleString() +
    (F.total ? ', ' + fmtBytes(Math.min(c.bytes, F.total)) + ' of ' + fmtBytes(F.total) : '');
}
function shareProgressSheet(F) {
  F.state = 'fetching';
  var c = shareCounts(F);
  openSheet({ kind: 'share', icon: 'share', title: 'Getting photos ready', text: shareLine(F),
    progress: F.total ? c.bytes / F.total : c.done / F.ids.length, cancel: 'Cancel', onCancel: function () { shareFinish(F); } });
}
function sharePaint(F, force) {
  var now = Date.now();
  if (!force && now - F.paintAt < 150) return;
  F.paintAt = now;
  if (!S.sheet || S.sheet.kind !== 'share') return;
  var c = shareCounts(F);
  if (F.state === 'fetching') sheetProgress(shareLine(F), F.total ? c.bytes / F.total : c.done / F.ids.length);
  else if (F.state === 'ready' && F.bi + 1 < F.batches.length && !$('sheet-wait').hidden) {
    $('sheet-wait-text').textContent = 'Getting the next ones ready: ' + shareLine(F);
  }
}
function shareFetchError(F) {
  var e = F.failed.e, it = S.lib.items[F.failed.id];
  var msg = (e && e.message) || "Couldn't get " + (it ? it.name : 'a file') + '.';
  if (e && (e.net || e.name === 'TypeError')) { netFailed(); msg = "Can't reach " + otherName() + '.'; }
  openSheet({ kind: 'share', icon: 'share', title: "Couldn't get " + (it ? it.name : 'a file'), text: msg,
    actions: [{ label: 'Try Again', style: 'solid', keep: true, fn: function () {
      // what already arrived stays; only the rest downloads again
      F.failed = null;
      F.tries = new Map();
      F.queue = [];
      F.next = F.saved.length;      // saved items are done; cached ones are skipped
      F.ids.slice(F.next, shareLimit(F)).forEach(function (id) { if (!cachedFile(id)) F.got.set(id, 0); });
      shareProgressSheet(F);
      sharePump(F);
    } }],
    cancel: 'Close', onCancel: function () { shareFinish(F); } });
}
function shareReady(F) {
  F.state = 'ready';
  // still inside the tap that started this (a quick batch, or files from before): open the share sheet right away
  var ua = navigator.userActivation;
  if (ua && ua.isActive && !F.noAuto) { shareGo(F); return; }
  var n = F.batches[F.bi].length;
  var more = F.bi + 1 < F.batches.length;
  openSheet({ kind: 'share', icon: 'share',
    title: F.saved.length ? 'Saved ' + plural(F.saved.length, 'item') + '. Next: ' + plural(n, 'item') : 'Ready to save ' + plural(n, 'item'),
    text: S.touch && !IS_ANDROID ? 'Tap Save, then choose Save Images or Save Videos in the share sheet.' :
      'Tap Save, then choose where they go.',
    wait: more ? 'Getting the next ones ready: ' + shareLine(F) : '',
    actions: [{ label: F.saved.length ? 'Save Next ' + n : 'Save', style: 'solid', keep: true, fn: function () { shareGo(F); } }],
    cancel: F.saved.length ? 'Stop' : 'Cancel', onCancel: function () { shareFinish(F); } });
}
// Runs straight from a tap: the share sheet needs one, so it can't open by itself after a download.
function shareGo(F) {
  var batch = F.batches[F.bi];
  var files = batch.map(cachedFile).filter(Boolean);
  var data = { files: files };
  var ok = false;
  try { ok = files.length > 0 && navigator.canShare(data); } catch (e) { ok = false; }
  if (!ok) {
    var rest = [].concat.apply([], F.batches.slice(F.bi));
    openSheet({ kind: 'share', icon: 'share', title: "These files can't be shared here",
      text: 'Download them as a ZIP instead.',
      actions: [{ label: 'Download as ZIP', style: 'solid', fn: function () { shareFinish(F); downloadZip(rest); } }],
      cancel: 'Close', onCancel: function () { shareFinish(F); } });
    return;
  }
  F.state = 'sharing';
  var p;
  try { p = navigator.share(data); } catch (e) { p = Promise.reject(e); }
  p.then(function () {
    if (S.share !== F) return;
    markImported(batch);
    F.saved = F.saved.concat(batch);
    batch.forEach(function (id) { var it = S.lib.items[id]; if (it) blobCache.delete(blobKey(it)); });
    F.bi++;
    if (F.bi >= F.batches.length) { shareFinish(F); return; }
    trimCache(F);
    if (batchReady(F, F.bi)) shareReady(F);
    else shareProgressSheet(F);
    sharePump(F);
  }, function (e) {
    if (S.share !== F) return;
    F.state = 'ready';
    if (e && e.name === 'AbortError') {   // the share sheet was closed without saving
      openSheet({ kind: 'share', icon: 'share', title: 'Not saved', text: 'The share sheet closed before anything was saved.',
        actions: [{ label: 'Try Again', style: 'solid', keep: true, fn: function () { shareGo(F); } }],
        cancel: 'Cancel', onCancel: function () { shareFinish(F); } });
      return;
    }
    if (e && e.name === 'NotAllowedError' && !F.noAuto) {   // no tap to go with it: ask for one
      F.noAuto = true;
      shareReady(F);
      return;
    }
    openSheet({ kind: 'share', icon: 'share', title: "Couldn't save", text: (e && e.message) || 'Sharing failed.',
      actions: [{ label: 'Try Again', style: 'solid', keep: true, fn: function () { shareGo(F); } }],
      cancel: 'Close', onCancel: function () { shareFinish(F); } });
  });
}
function shareFinish(F) {
  if (S.share === F) S.share = null;
  if (F.ctrl) F.ctrl.abort();
  if (S.sheet && S.sheet.kind === 'share') closeSheet();
  if (F.saved.length) {
    setSelecting(false);
    if (!offerDelete(F.saved, true)) toast('Saved ' + plural(F.saved.length, 'item') + '.');
  }
}

// ------------------------------------------------------------------ transfer drawer
function Job(kind, title, count, total) {
  this.kind = kind;
  this.count = count;
  this.total = total;
  this.done = 0;
  this.index = 0;
  this.fileName = '';
  this.fileSize = 0;
  this.fileDone = 0;
  this.speed = 0;
  this.acc = 0;
  this.lastT = performance.now();
  this.started = this.lastT;
  this.ctrl = new AbortController();
  this.cancelled = false;
  this.state = 'run';
  this.isWaiting = false;
  this.isSaving = false;
  this.xhr = null;
  this.raf = 0;
  var row = document.createElement('div');
  row.className = 'job';
  var icon = kind === 'folder' ? 'i-folder' : kind === 'upload' ? 'i-up' : 'i-zip';
  row.innerHTML = '<div class="job-icon"><svg><use href="#' + icon + '"/></svg></div>' +
    '<div class="job-main"><div class="job-title"></div><div class="bar"><div class="fill"></div></div>' +
    '<div class="bar thin zero"><div class="fill"></div></div><div class="job-sub"></div></div>' +
    '<div class="job-act"></div>' +
    '<button type="button" class="job-x" title="Stop"><svg><use href="#i-close"/></svg></button>';
  this.row = row;
  this.titleEl = row.querySelector('.job-title');
  this.titleEl.textContent = title;
  var fills = row.querySelectorAll('.fill');
  this.bar = fills[0];
  this.fileBar = fills[1];
  this.fileBarBox = row.querySelectorAll('.bar')[1];
  this.sub = row.querySelector('.job-sub');
  this.act = row.querySelector('.job-act');
  var self = this;
  row.querySelector('.job-x').addEventListener('click', function () {
    if (self.state === 'run') self.cancel(); else self.remove();
  });
  $('jobs').appendChild(row);
  S.jobs.push(this);
  openDrawer();
  this.render();
  updateJobIndicator();
}
Job.prototype.setFile = function (name, size, index) {
  this.fileName = name;
  this.fileSize = size;
  this.fileDone = 0;
  this.index = index;
  this.isSaving = false;
  this.schedule();
};
Job.prototype.progress = function (n) {
  this.done += n;
  this.fileDone += n;
  if (n > 0) {
    this.acc += n;
    var now = performance.now(), dt = now - this.lastT;
    if (dt >= 400) {
      var inst = this.acc * 1000 / dt;
      this.speed = this.speed ? this.speed * 0.65 + inst * 0.35 : inst;
      this.acc = 0;
      this.lastT = now;
    }
  }
  this.schedule();
};
Job.prototype.waiting = function (on) { this.isWaiting = on; this.schedule(); };
Job.prototype.saving = function (on) { this.isSaving = on; this.schedule(); };
Job.prototype.schedule = function () {
  var self = this;
  if (!this.raf) this.raf = requestAnimationFrame(function () { self.raf = 0; self.render(); });
};
Job.prototype.render = function () {
  var pct = this.total > 0 ? clamp(this.done / this.total, 0, 1) : (this.count ? this.index / this.count : 0);
  this.bar.style.width = (pct * 100).toFixed(2) + '%';
  this.bar.parentNode.classList.toggle('zero', pct <= 0 && this.state === 'run');
  var fpct = this.fileSize > 0 ? clamp(this.fileDone / this.fileSize, 0, 1) : 0;
  this.fileBar.style.width = (fpct * 100).toFixed(2) + '%';
  this.fileBarBox.classList.toggle('zero', fpct <= 0);
  this.fileBarBox.classList.toggle('busy', this.isSaving && this.state === 'run');
  this.fileBarBox.hidden = this.state !== 'run' || this.count < 2 && !this.isSaving;
  if (this.state !== 'run') return;
  var s;
  if (this.isWaiting) {
    s = 'Waiting for ' + otherName() + ELLIPSIS;
  } else {
    var verb = this.kind === 'upload' ? (this.isSaving ? 'Adding to Camera Roll: ' : 'Sending ') : '';
    s = verb + this.fileName;
    if (this.count > 1) s += ' (' + (this.index + 1).toLocaleString() + ' of ' + this.count.toLocaleString() + ')';
    if (this.total > 0) {
      s += '. ' + fmtBytes(Math.max(0, this.done)) + ' of ' + fmtBytes(this.total);
      if (this.speed > 0 && performance.now() - this.started > 1500) {
        s += ', ' + fmtBytes(this.speed) + '/s';
        var eta = fmtEta((this.total - this.done) / this.speed);
        if (eta) s += ', ' + eta;
      }
    }
  }
  this.sub.textContent = s;
};
Job.prototype.cancel = function () {
  if (this.state !== 'run') return;
  this.cancelled = true;
  this.ctrl.abort();
  if (this.xhr) this.xhr.abort();
};
Job.prototype.end = function (state, text, retry) {
  this.state = state;
  this.isSaving = false;
  this.row.classList.add(state === 'done' ? 'done' : state === 'failed' ? 'failed' : 'stopped');
  if (state === 'done') this.bar.style.width = '100%';
  this.render();
  this.sub.textContent = text;
  this.row.querySelector('.job-x').title = 'Remove';
  if (retry) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'pill-btn';
    b.textContent = 'Try Again';
    var self = this;
    b.addEventListener('click', function () { self.remove(); retry(); });
    this.act.appendChild(b);
  }
  updateJobIndicator();
  maybeCloseDrawer();
};
Job.prototype.remove = function () {
  this.row.remove();
  S.jobs = S.jobs.filter(function (j) { return j !== this; }, this);
  updateJobIndicator();
  if (!S.jobs.length) closeDrawer();
};
function runningJobs() { return S.jobs.filter(function (j) { return j.state === 'run'; }); }
function openDrawer() {
  clearTimeout(S.drawerTimer);
  $('drawer').classList.add('open');
  updateJobIndicator();
}
function closeDrawer() {
  $('drawer').classList.remove('open');
  updateJobIndicator();
}
function maybeCloseDrawer() {
  clearTimeout(S.drawerTimer);
  if (runningJobs().length) return;
  if (S.jobs.some(function (j) { return j.state === 'failed'; })) return;
  S.drawerTimer = setTimeout(function () {
    if (runningJobs().length || $('drawer').matches(':hover')) { maybeCloseDrawer(); return; }
    closeDrawer();
    setTimeout(function () {
      S.jobs.filter(function (j) { return j.state !== 'run'; }).forEach(function (j) { j.remove(); });
    }, 450);
  }, 5000);
}
function updateJobIndicator() {
  var run = runningJobs();
  var open = $('drawer').classList.contains('open');
  var b = $('status-job');
  b.hidden = open || !S.jobs.length;
  $('status-job-text').textContent = run.length ? (run.length === 1 ? '1 transfer' : run.length + ' transfers') :
    'Transfers';
  b.querySelector('.spinner').hidden = !run.length;
}

// ------------------------------------------------------------------ uploads
function canUpload() { return S.screen === 'app' && S.uploads; }
// Why the iPhone would turn this file away for its size, or '' if it wouldn't. room = /api/status "maxUpload".
function sizeProblem(f, room) {
  if (f.size > MAX_UPLOAD) return MSG_TOO_BIG;
  if (f.size > MAX_PHOTO && PHOTO_EXTS.indexOf(extOf(f.name)) >= 0) return MSG_PHOTO_BIG;
  if (typeof room === 'number' && f.size > room) return "There isn't enough free space on " + otherName() + ' for this file.';
  return '';
}
// Asked right before each file: the room left changes as files land (and other computers may be sending too).
function freshStatus() {
  return api('/api/status', { timeout: 10000 }).then(function (s) {
    applyJobs(s);
    applyStatus(s);
    return s || {};
  }, function () { return {}; });   // the upload itself finds out what's wrong
}
function onFilesChosen(files) {
  if (!files.length) return;
  if (!S.uploads) { showAlert('Uploads are off', 'Uploads are turned off on ' + otherName() + '.'); return; }
  var ok = [], heic = [], other = [], big = [], bigPhoto = [], empty = [];
  files.forEach(function (f) {
    var ext = extOf(f.name);
    if (f.name.charAt(0) === '.') return;
    if (ext === 'heic' || ext === 'heif') heic.push(f.name);
    else if (UPLOAD_EXTS.indexOf(ext) < 0) { if (!f._fromDir) other.push(f.name); }
    else if (f.size === 0) empty.push(f.name);
    else if (sizeProblem(f) === MSG_TOO_BIG) big.push(f.name);
    else if (sizeProblem(f) === MSG_PHOTO_BIG) bigPhoto.push(f.name);
    else ok.push(f);
  });
  var problems = [];
  if (heic.length) problems.push(["HEIC photos can't be opened on iOS 6. Export them as JPEG first.", heic]);
  if (other.length) problems.push(['PhotoBeam can add JPEG, PNG and GIF photos and MOV, MP4 and M4V videos.', other]);
  if (big.length) problems.push([MSG_TOO_BIG, big]);
  if (bigPhoto.length) problems.push([MSG_PHOTO_BIG, bigPhoto]);
  if (empty.length) problems.push(['These files are empty.', empty]);
  if (problems.length) {
    var n = heic.length + other.length + big.length + bigPhoto.length + empty.length;
    var title = !ok.length && n === 1 ? "This file can't be added" :
      ok.length ? plural(n, 'file') + ' will be left out' : "These files can't be added";
    showAlert(title, problems);
  }
  if (!ok.length) return;
  var total = ok.reduce(function (t, f) { return t + f.size; }, 0);
  var job = new Job('upload', 'Adding ' + plural(ok.length, 'item') + ' to ' + otherName(), ok.length, total);
  S.upChain = S.upChain.then(function () { return runUploads(job, ok); });
}
function putFile(f, job) {
  return new Promise(function (resolve, reject) {
    var xhr = new XMLHttpRequest();
    job.xhr = xhr;
    var sent = 0;
    xhr.open('PUT', '/api/upload?name=' + encodeURIComponent(f.name));
    xhr.setRequestHeader('X-PhotoBeam', '1');
    xhr.setRequestHeader('Content-Type', f.type || 'application/octet-stream');
    xhr.upload.onprogress = function (e) {
      var d = e.loaded - sent;
      if (d > 0) { sent = e.loaded; job.progress(d); }
    };
    xhr.upload.onload = function () { job.saving(true); };
    xhr.onload = function () {
      job.xhr = null;
      var body = null;
      try { body = JSON.parse(xhr.responseText); } catch (e) { body = null; }
      if (xhr.status >= 200 && xhr.status < 300) {
        netOk();
        if (sent < f.size) job.progress(f.size - sent);
        resolve();
        return;
      }
      job.progress(-sent);
      if (xhr.status === 401) needAuth();
      if (xhr.status === 403 && body && /turned off/i.test(body.error || '')) setUploads(false);
      reject(new HttpError(xhr.status, body && body.error));
    };
    xhr.onerror = function () { job.xhr = null; job.progress(-sent); netFailed(); reject(new NetError()); };
    xhr.onabort = function () { job.xhr = null; job.progress(-sent); reject({ aborted: true }); };
    xhr.send(f);
  });
}
function runUploads(job, files) {
  var added = 0, failed = [];
  var i = 0;
  S.streams++;
  function next() {
    if (job.cancelled || i >= files.length) return Promise.resolve();
    var f = files[i];
    job.setFile(f.name, f.size, i);
    return freshStatus().then(function (s) {
      if (job.cancelled) throw { aborted: true };
      if (s.uploads === false) throw new HttpError(403, 'Uploads are turned off on ' + otherName() + '.');
      var why = sizeProblem(f, s.maxUpload);
      if (why) throw new HttpError(0, why);   // the iPhone can't take it: this file fails here, unsent
      return putFile(f, job);
    }).then(function () { added++; S.uploadedSince++; }, function (e) {
      if (job.cancelled) return;
      failed.push(f);
      job.lastError = e && e.message;
      if (e && e.status === 403) job.stopAll = true;
    }).then(function () {
      i++;
      if (job.stopAll) return;
      if (added % 5 === 0) pollSoon(0);
      return next();
    });
  }
  return next().then(function () {
    S.streams--;
    pumpThumbs();
    pollSoon(0);
    if (job.cancelled) { job.end('cancelled', 'Stopped. ' + plural(added, 'item') + ' added.'); return; }
    if (failed.length || job.stopAll) {
      var left = files.length - added;
      var msg = (added ? 'Added ' + plural(added, 'item') + '. ' : '') + plural(left, 'item') + " couldn't be added." +
        (job.lastError ? ' ' + job.lastError : '');
      job.end('failed', msg, job.stopAll ? null : function () { onFilesChosen(failed); });
    } else {
      job.end('done', 'Added ' + plural(added, 'item') + ' to the Camera Roll.');
    }
  });
}
function readEntry(entry, out, depth) {
  if (entry.isFile) {
    return new Promise(function (res) {
      entry.file(function (f) { if (depth > 0) f._fromDir = true; out.push(f); res(); }, function () { res(); });
    });
  }
  if (!entry.isDirectory || depth > 6) return Promise.resolve();
  var reader = entry.createReader();
  function batch() {
    return new Promise(function (res) { reader.readEntries(res, function () { res([]); }); }).then(function (list) {
      if (!list.length) return;
      return list.reduce(function (p, en) { return p.then(function () { return readEntry(en, out, depth + 1); }); },
        Promise.resolve()).then(batch);
    });
  }
  return batch();
}
function filesFromDrop(dt) {
  var entries = [];
  if (dt.items && dt.items.length && typeof dt.items[0].webkitGetAsEntry === 'function') {
    for (var k = 0; k < dt.items.length; k++) {
      if (dt.items[k].kind !== 'file') continue;
      var en = dt.items[k].webkitGetAsEntry();
      if (en) entries.push(en);
    }
  }
  if (!entries.length) return Promise.resolve(Array.prototype.slice.call(dt.files || []));
  var out = [];
  return entries.reduce(function (p, en) { return p.then(function () { return readEntry(en, out, 0); }); },
    Promise.resolve()).then(function () { return out; });
}
function hasFiles(e) {
  var t = e.dataTransfer && e.dataTransfer.types;
  return !!t && Array.prototype.indexOf.call(t, 'Files') >= 0;
}
var dropTimer = 0;
function showDrop() {
  var d = $('drop');
  var on = S.uploads;
  d.classList.toggle('off', !on);
  $('drop-title').textContent = on ? 'Drop to add to ' + otherName() : 'Uploads are turned off on ' + otherName();
  $('drop-text').textContent = on ? 'Photos and videos go to its Camera Roll.' :
    'Turn on Allow Uploads in PhotoBeam on ' + otherName() + '.';
  d.hidden = false;
  clearTimeout(dropTimer);
  dropTimer = setTimeout(hideDrop, 700);
}
function hideDrop() { clearTimeout(dropTimer); $('drop').hidden = true; }

// ------------------------------------------------------------------ viewer
// Modes: "browse" (tapped from the grid), "save" (one at a time through a list, with a tip), "one" (the tip for the
// item shown, from its Save button, then back to browsing).
function lockPage() { document.body.classList.toggle('locked', !!(S.v || S.sheet)); }
function openViewer(list, i, mode) {
  if (!S.lib || !list.length) return;
  closeSheet();
  if (S.v) vClearMedia();
  S.v = { list: list.slice(), i: clamp(i, 0, list.length - 1), mode: mode || 'browse', seq: 0, timer: 0, ptr: null,
    anim: false, dl: null };
  var vw = $('viewer');
  vw.hidden = false;
  vw.classList.remove('bare');
  vw.style.backgroundColor = '';
  $('v-slide').style.transform = '';
  lockPage();
  vShow();
}
function closeViewer() {
  if (!S.v) return;
  clearTimeout(S.v.timer);
  vClearMedia();
  var id = S.v.list[S.v.i];
  S.v = null;
  $('viewer').hidden = true;
  lockPage();
  if (id && S.loc.has(id)) revealMount(id);
}
// the library changed under the viewer: keep the item shown if it is still there, else show the one in its place
function viewerPrune(keep) {
  var V = S.v;
  if (!V) return;
  var cur = V.list[V.i];
  var list = V.list.filter(keep);
  if (!list.length) { closeViewer(); return; }
  if (keep(cur)) { V.list = list; V.i = list.indexOf(cur); vInfo(); return; }
  var before = V.list.slice(0, V.i).filter(keep).length;
  V.list = list;
  V.i = Math.min(before, list.length - 1);
  if (V.mode === 'one') V.mode = 'browse';
  vShow();
}
function vClearMedia() {
  var slide = $('v-slide');
  var v = slide.querySelector('video');
  if (v) { v.pause(); v.removeAttribute('src'); v.load(); }
  slide.textContent = '';
}
function vShow() {
  var V = S.v;
  var it = S.lib.items[V.list[V.i]];
  if (!it) { closeViewer(); return; }
  var seq = ++V.seq;
  clearTimeout(V.timer);
  vClearMedia();
  var slide = $('v-slide');
  if (it.video) {
    var v = document.createElement('video');
    v.controls = true;
    v.playsInline = true;
    v.setAttribute('playsinline', '');
    v.preload = 'metadata';
    v.poster = previewUrl(it);
    v.src = originalUrl(it, true);
    slide.appendChild(v);
  } else {
    var img = document.createElement('img');
    img.alt = it.name;
    img.src = previewUrl(it);
    slide.appendChild(img);
    // the original takes the preview's place once it has loaded, so touch and hold saves the full picture
    V.timer = setTimeout(function () {
      var hi = new Image();
      hi.onload = function () { if (S.v && S.v.seq === seq) img.src = hi.src; };
      hi.src = originalUrl(it, true);
    }, 250);
  }
  [V.list[V.i - 1], V.list[V.i + 1]].forEach(function (nid) {
    var nit = nid && S.lib.items[nid];
    if (nit) { var im = new Image(); im.src = previewUrl(nit); }
  });
  vInfo();
}
function vInfo() {
  var V = S.v;
  var id = V.list[V.i], it = S.lib.items[id];
  if (!it) return;
  $('v-pos').textContent = V.list.length > 1 ? (V.i + 1).toLocaleString() + ' of ' + V.list.length.toLocaleString() : '';
  $('v-name').textContent = it.name;
  var meta = [fmtWhen(it.date)];
  if (it.video && it.dur) meta.push(fmtDur(it.dur));
  if (it.size) meta.push(fmtBytes(it.size));
  $('v-meta').textContent = meta.join(', ');
  $('v-prev').disabled = V.i <= 0;
  $('v-next').disabled = V.i >= V.list.length - 1;
  var saving = V.mode !== 'browse';
  $('v-save').hidden = saving;
  $('v-delete').hidden = saving || !(S.deletes && deletable([id]).length);
  $('v-skip').hidden = !saving;
  $('v-done').hidden = !saving;
  var tip = '';
  if (saving) {
    var last = V.mode === 'one' || V.i >= V.list.length - 1;
    if (S.touch && !it.video) {
      tip = IS_ANDROID ? 'Touch and hold the photo, then tap Download image.' :
        'Touch and hold the photo, then tap Save to Photos.';
      $('v-done').textContent = 'Saved';
    } else if (S.touch) {
      tip = IS_ANDROID ? 'Tap Download. The video goes to your Downloads.' :
        'Tap Download, then open it in the Files app and tap Save Video.';
      $('v-done').textContent = V.dl === id ? (last ? 'Done' : 'Next') : 'Download';
    } else {
      $('v-done').textContent = 'Download';
    }
    $('v-skip').textContent = V.mode === 'one' ? 'Cancel' : last ? 'Close' : 'Skip';
  }
  $('v-tip').textContent = tip;
  $('v-tip').hidden = !tip;
}
// "Saved" (a photo saved by touch and hold) marks it saved here; a download is marked when the iPhone says it was sent
function vDone() {
  var V = S.v;
  if (!V) return;
  var id = V.list[V.i], it = S.lib.items[id];
  if (!it) return;
  if (S.touch && !it.video) { markImported([id]); vNext(); return; }
  if (V.dl !== id) {
    V.dl = id;
    downloadOne(id);
    if (S.touch) { vInfo(); return; }
  }
  vNext();
}
function vNext() {
  var V = S.v;
  if (V.mode === 'one') { V.mode = 'browse'; vInfo(); return; }
  if (V.i < V.list.length - 1) vStep(1);
  else closeViewer();
}
function vSkip() {
  var V = S.v;
  if (!V) return;
  if (V.mode === 'one') { V.mode = 'browse'; vInfo(); return; }
  if (V.i < V.list.length - 1) vStep(1);
  else closeViewer();
}
function vStep(d) {
  var V = S.v;
  if (!V || V.anim) return;
  var j = V.i + d;
  var slide = $('v-slide');
  if (j < 0 || j >= V.list.length) { vSnap(); return; }
  if (V.mode === 'one') V.mode = 'browse';
  V.anim = true;
  slide.classList.add('anim');
  slide.style.transform = 'translateX(' + (-d * 100) + '%)';
  setTimeout(function () {
    if (S.v !== V) return;
    slide.classList.remove('anim');
    V.i = j;
    vShow();
    slide.style.transform = 'translateX(' + (d * 100) + '%)';
    void slide.offsetWidth;
    slide.classList.add('anim');
    slide.style.transform = '';
    setTimeout(function () { slide.classList.remove('anim'); V.anim = false; }, 260);
  }, 190);
}
function vSnap() {
  var slide = $('v-slide');
  slide.classList.add('anim');
  slide.style.transform = '';
  slide.style.opacity = '';
  $('viewer').style.backgroundColor = '';
  setTimeout(function () { slide.classList.remove('anim'); }, 260);
}
// swipe left or right to move, down to close; a tap on the picture hides the bars
function vDown(e) {
  var V = S.v;
  if (!V || V.anim || !e.isPrimary || (e.pointerType === 'mouse' && e.button !== 0)) return;
  V.ptr = { id: e.pointerId, x: e.clientX, y: e.clientY, dx: 0, dy: 0, axis: '', t: Date.now(), target: e.target };
}
function vMove(e) {
  var V = S.v, P = V && V.ptr;
  if (!P || e.pointerId !== P.id) return;
  P.dx = e.clientX - P.x;
  P.dy = e.clientY - P.y;
  if (!P.axis) {
    if (Math.abs(P.dx) < 10 && Math.abs(P.dy) < 10) return;
    P.axis = Math.abs(P.dx) > Math.abs(P.dy) ? 'x' : 'y';
  }
  var slide = $('v-slide');
  if (P.axis === 'x') {
    var dx = P.dx;
    if ((dx > 0 && V.i === 0) || (dx < 0 && V.i === V.list.length - 1)) dx /= 3;
    slide.style.transform = 'translateX(' + dx + 'px)';
  } else if (P.dy > 0) {
    slide.style.transform = 'translateY(' + P.dy + 'px) scale(' + Math.max(0.8, 1 - P.dy / 1200).toFixed(3) + ')';
    $('viewer').style.backgroundColor = 'rgba(0,0,0,' + Math.max(0.3, 1 - P.dy / 500).toFixed(3) + ')';
  }
}
function vUp(e) {
  var V = S.v, P = V && V.ptr;
  if (!P || e.pointerId !== P.id) return;
  V.ptr = null;
  if (e.type === 'pointercancel') { if (P.axis) vSnap(); return; }
  if (!P.axis) {
    var tag = P.target && P.target.tagName;
    if (tag === 'IMG' || P.target === $('v-stage') || P.target === $('v-slide')) $('viewer').classList.toggle('bare');
    return;
  }
  var w = $('v-stage').clientWidth;
  var fast = Date.now() - P.t < 300;
  if (P.axis === 'x') {
    var d = 0;
    if (P.dx < -Math.min(80, w * 0.2) || (fast && P.dx < -30)) d = 1;
    else if (P.dx > Math.min(80, w * 0.2) || (fast && P.dx > 30)) d = -1;
    if (d && V.i + d >= 0 && V.i + d < V.list.length) { vStep(d); return; }
  } else if (P.dy > 110 || (fast && P.dy > 50)) {
    closeViewer();
    return;
  }
  vSnap();
}

// ------------------------------------------------------------------ sheets (action sheet style, from the bottom)
// o: { kind, icon: 'danger'|'share'|'down'|'done', title, text, notes, wait, progress, rows, actions, cancel, onCancel }
var SHEET_ICONS = { danger: 'i-trash', share: 'i-share', down: 'i-down', done: 'i-check' };
function openSheet(o) {
  S.sheet = { kind: o.kind || '', onCancel: o.onCancel || null };
  var head = !!(o.title || o.text || o.wait || (o.notes && o.notes.length) || o.progress !== undefined || o.steps);
  $('sheet-head').classList.toggle('none', !head);
  var icon = $('sheet-icon');
  icon.hidden = !o.icon;
  if (o.icon) {
    icon.className = 'sheet-icon' + (o.icon === 'danger' ? '' : ' calm');
    icon.innerHTML = '<svg><use href="#' + (SHEET_ICONS[o.icon] || 'i-down') + '"/></svg>';
  }
  $('sheet-title').textContent = o.title || '';
  $('sheet-title').hidden = !o.title;
  $('sheet-text').textContent = o.text || '';
  var ul = $('sheet-notes');
  ul.textContent = '';
  (o.notes || []).forEach(function (t) { var li = document.createElement('li'); li.textContent = t; ul.appendChild(li); });
  ul.hidden = !(o.notes && o.notes.length);
  var ol = $('sheet-steps');
  ol.textContent = '';
  (o.steps || []).forEach(function (st) {
    var li = document.createElement('li');
    li.appendChild(document.createTextNode(st.text));
    if (st.sub) { var sub = document.createElement('span'); sub.className = 'step-sub'; sub.textContent = st.sub; li.appendChild(sub); }
    if (st.button) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'step-btn';
      b.textContent = st.button.label;
      b.addEventListener('click', st.button.fn);
      li.appendChild(document.createElement('br'));
      li.appendChild(b);
    }
    ol.appendChild(li);
  });
  ol.hidden = !(o.steps && o.steps.length);
  $('sheet-fp').textContent = o.fp || '';
  $('sheet-fp').hidden = !o.fp;
  $('sheet-wait-text').textContent = o.wait || '';
  $('sheet-wait').hidden = !o.wait;
  $('sheet-bar').hidden = o.progress === undefined;
  if (o.progress !== undefined) $('sheet-fill').style.width = (clamp(o.progress, 0, 1) * 100).toFixed(1) + '%';
  var list = $('sheet-list');
  list.textContent = '';
  (o.rows || []).forEach(function (r) {
    if (r.head) {
      var h = document.createElement('div');
      h.className = 'sheet-sec';
      h.textContent = r.head;
      list.appendChild(h);
      return;
    }
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'sheet-act row' + (r.on ? ' on' : '');
    b.innerHTML = '<svg class="ri"><use href="#' + r.icon + '"/></svg><span class="rn"></span><span class="rc"></span>' +
      '<svg class="rk"><use href="#i-check"/></svg>';
    b.querySelector('.rn').textContent = r.label;
    b.querySelector('.rc').textContent = r.count.toLocaleString();
    b.addEventListener('click', r.fn);
    list.appendChild(b);
  });
  (o.actions || []).forEach(function (a) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'sheet-act' + (a.style ? ' ' + a.style : '');
    b.textContent = a.label;
    b.disabled = !!a.disabled;
    // a red button that takes the place of another one (the offer after a save, a delete) waits a moment, so a
    // second tap meant for the button before it can't delete anything
    var armed = !/danger/.test(a.style || '');
    if (!armed) setTimeout(function () { armed = true; }, 700);
    b.addEventListener('click', function () {
      if (b.disabled || !armed) return;
      if (a.keep) b.disabled = true; else closeSheet();
      a.fn();
    });
    list.appendChild(b);
  });
  list.hidden = !list.firstChild;
  $('sheet-cancel').textContent = o.cancel || 'Cancel';
  $('sheet').hidden = false;
  lockPage();
}
function closeSheet() {
  if (!S.sheet) return;
  S.sheet = null;
  $('sheet').hidden = true;
  lockPage();
}
function cancelSheet() {
  var cb = S.sheet && S.sheet.onCancel;
  closeSheet();
  if (cb) cb();
}
function sheetProgress(text, p) {
  $('sheet-text').textContent = text;
  $('sheet-bar').hidden = false;
  $('sheet-fill').style.width = (clamp(p, 0, 1) * 100).toFixed(1) + '%';
}
function moreSheet() {
  var acts = [];
  if (S.uploads) acts.push({ label: 'Add Photos and Videos', fn: function () { $('file-pick').click(); } });
  if (setupAvailable()) acts.push({ label: 'Set Up Save to Photos', fn: function () { setupSheet(); } });
  acts.push({ label: S.order === 'newest' ? 'Show Oldest First' : 'Show Newest First',
    fn: function () { setOrder(S.order === 'newest' ? 'oldest' : 'newest'); } });
  var h = S.hello || {};
  var sub = [];
  if (h.model) sub.push(h.model);
  if (h.ios) sub.push('iOS ' + h.ios);
  openSheet({ kind: 'menu', title: S.deviceName || 'PhotoBeam', text: sub.join(', '), actions: acts, cancel: 'Cancel' });
}

// ------------------------------------------------------------------ delete from iPhone
// Only Camera Roll items can be deleted (an item of another album that is also in the Camera Roll has the same id).
// The iPhone with PhotoBeam asks the person to confirm with an alert of its own; this page waits for that answer.
// Deleting is permanent on iOS 6: there is no Recently Deleted.
function deletable(ids) {
  if (!S.lib || !S.hasRoll) return [];
  var items = S.lib.items;
  return ids.filter(function (id) { return items[id] && S.cameraRoll.has(id); });
}
function askDelete(ids) {
  if (!S.deletes || !S.lib || S.del) return;
  var items = S.lib.items;
  ids = ids.filter(function (id) { return items[id]; });
  var dels = deletable(ids);
  if (!dels.length) return;
  var other = ids.length - dels.length;
  var over = dels.length > DEL_MAX;
  if (over) dels = dels.slice(0, DEL_MAX);
  var notDl = dels.filter(function (id) { return !S.imported.has(id); }).length;
  var n = dels.length;
  S.del = { stage: 'confirm', ids: dels, seq: ++S.delSeq, request: '', total: n };
  var notes = [];
  if (notDl) {
    notes.push(n === 1 ? "It hasn't been saved on this device yet." :
      (notDl === n ? 'None of them have' : notDl.toLocaleString() + ' of them ' + (notDl === 1 ? "hasn't" : "haven't")) +
      ' been saved on this device yet.');
  }
  if (other) notes.push(other === 1 ? '1 item from another album will be skipped.' :
    other.toLocaleString() + ' items from other albums will be skipped.');
  if (over) notes.push('Up to ' + DEL_MAX.toLocaleString() + ' items can be deleted at a time, so the rest stay for now.');
  openSheet({ kind: 'delete', icon: 'danger',
    title: 'Delete ' + plural(n, 'item') + ' from ' + otherName() + '?',
    text: (n === 1 ? 'It will be removed' : 'They will be removed') + ' from the Camera Roll on ' + otherName() +
      ". This can't be undone.",
    notes: notes,
    actions: [{ label: 'Delete', style: 'danger-solid', keep: true, fn: sendDelete }],
    cancel: 'Cancel', onCancel: closeDelete });
}
function closeDelete() {
  if (!S.del) return;
  S.delSeq++;     // a poll still on its way is ignored
  S.del = null;
  if (S.sheet && S.sheet.kind === 'delete') closeSheet();
}
function delSheet(o) {
  o.kind = 'delete';
  o.onCancel = closeDelete;
  o.cancel = o.cancel || 'Close';
  openSheet(o);
}
function delResult(title, text) {
  if (!S.del) return;
  S.del.stage = 'result';
  delSheet({ icon: 'done', title: title, text: text, cancel: 'OK' });
}
function sendDelete() {
  var D = S.del, seq = D.seq;
  D.stage = 'sending';
  delSheet({ icon: 'danger', title: 'Delete ' + plural(D.ids.length, 'item'), wait: 'Asking ' + otherName() + ELLIPSIS });
  api('/api/delete', { method: 'POST', json: { ids: D.ids }, timeout: 20000 }).then(function (r) {
    if (seq !== S.delSeq) return;
    if (!r || !r.request) throw new HttpError(500, cap(otherName()) + " didn't answer.");
    D.request = String(r.request);
    D.total = Number(r.count) || D.ids.length;
    D.stage = 'waiting';
    delSheet({ icon: 'danger', title: 'Confirm on ' + otherName(), text: 'Tap Delete there to finish.',
      wait: 'Waiting' + ELLIPSIS });
    pollDelete(seq, 0);
  }, function (e) {
    if (seq !== S.delSeq) return;
    if (e.status === 401) { closeDelete(); return; }   // api() has gone back to pairing
    if (e.status === 403 && /turned off/i.test(e.message)) setDeletes(false);
    delResult("Couldn't delete", e.net ? "Can't reach " + otherName() + '. Nothing was deleted.' : e.message);
  });
}
function pollDelete(seq, errSince) {
  var D = S.del;
  if (!D || seq !== S.delSeq) return;
  var t0 = Date.now();
  api('/api/delete/' + encodeURIComponent(D.request), { timeout: 35000 }).then(function (r) {
    if (seq !== S.delSeq) return;
    var st = r && r.state;
    if (st === 'pending') { pollDelete(seq, 0); return; }
    if (st === 'deleting') {
      var total = Number(r.total) || D.total, done = Math.min(total, Number(r.done) || 0);
      if (D.stage !== 'deleting') {
        D.stage = 'deleting';
        delSheet({ icon: 'danger', title: 'Deleting', text: ' ', progress: 0 });
      }
      sheetProgress(done.toLocaleString() + ' of ' + total.toLocaleString() + ELLIPSIS, total ? done / total : 0);
      // ask again at once, but never more than about three times a second
      setTimeout(function () { pollDelete(seq, 0); }, Math.max(0, 300 - (Date.now() - t0)));
      return;
    }
    if (st === 'done') {
      var gone = Array.isArray(r.deleted) ? r.deleted.map(String) : [];
      var failed = Math.max(0, Number(r.failed) || 0);
      dropItems(gone);
      pollSoon(0);   // the library version moved: reload it
      var n = gone.length;
      if (!failed) delResult('Deleted ' + plural(n, 'item') + '.', '');
      else if (n) delResult('Deleted ' + plural(n, 'item') + '. ' + failed.toLocaleString() + " couldn't be deleted.",
        r.error ? String(r.error) : '');
      else delResult((failed === 1 ? "The item couldn't" : "The items couldn't") + ' be deleted.', r.error ? String(r.error) : '');
      if (n && S.select && !S.sel.size) setSelecting(false);
      return;
    }
    if (st === 'denied') { delResult(cap(otherName()) + ' said no.', 'Nothing was deleted.'); return; }
    delResult('No answer from ' + otherName() + '. Try again.', '');
  }, function (e) {
    if (seq !== S.delSeq) return;
    if (e.status === 401) { closeDelete(); return; }
    if (e.net || e.status >= 500) {
      var since = errSince || Date.now();
      if (Date.now() - since > DEL_GIVE_UP_MS) {
        delResult('Lost touch with ' + otherName(), 'Check its Camera Roll to see if anything was deleted.');
        return;
      }
      sleep(2000).then(function () { pollDelete(seq, since); });
      return;
    }
    delResult("Couldn't delete", e.message);
  });
}

// After a confirmed save (the device sent all of a download, or the share sheet saved): offer to delete those items
// from the device with PhotoBeam, once per save. A sheet when the screen is free; else a small banner whose Delete
// opens the same sheet. The device itself still asks before anything goes.
function offerDelete(ids, always) {
  if (!S.deletes || !S.lib) return false;
  if (!always && ids.length < 2) return false;
  var all = new Set(S.offer ? S.offer.ids : []);
  ids.forEach(function (id) { all.add(id); });
  S.offer = { ids: Array.from(all) };
  pruneOffer();
  if (!S.offer) return false;
  if (S.sheet || S.v || S.del || S.screen !== 'app') { offerBanner(); return true; }
  offerSheet();
  return true;
}
function pruneOffer() {
  if (!S.offer || !S.lib) return;
  var items = S.lib.items;
  S.offer.ids = S.offer.ids.filter(function (id) { return items[id]; });
  if (!S.deletes || !deletable(S.offer.ids).length) hideOffer();
}
function offerBanner() {
  var n = S.offer.ids.length;
  $('offer-text').textContent = 'Saved ' + plural(n, 'item') + '. Delete ' + (n === 1 ? 'it' : 'them') + ' from ' +
    otherName() + '?';
  $('offer').hidden = false;
}
function offerSheet() {
  pruneOffer();
  if (!S.offer) return;
  $('offer').hidden = true;
  var ids = S.offer.ids, dels = deletable(ids).slice(0, DEL_MAX);
  var n = ids.length, other = ids.length - deletable(ids).length;
  var notes = [];
  if (other) notes.push(other === 1 ? '1 item from another album stays.' : other.toLocaleString() + ' items from other albums stay.');
  openSheet({ kind: 'offer', icon: 'danger',
    title: 'Saved ' + plural(n, 'item'),
    text: (n === 1 ? 'It is' : 'They are') + ' on ' + hereName() + ' now. Delete ' + (n === 1 ? 'it' : 'them') + ' from ' +
      otherName() + " to free up space? This can't be undone.",
    notes: notes,
    actions: [{ label: 'Delete from ' + otherName(), style: 'danger-solid', keep: true, fn: function () {
      S.offer = null;
      if (S.del || !S.deletes) return;
      S.del = { stage: 'confirm', ids: dels, seq: ++S.delSeq, request: '', total: dels.length };
      sendDelete();
    } }],
    cancel: 'Keep', onCancel: hideOffer });
}
function refreshOffer() {
  pruneOffer();
  if (S.offer && !$('offer').hidden) offerBanner();
}
function hideOffer() {
  S.offer = null;
  $('offer').hidden = true;
}

// ------------------------------------------------------------------ alerts and toasts
function showAlert(title, body, buttons) {
  var wrap = $('alert');
  $('alert-title').textContent = title;
  var t = $('alert-text');
  t.textContent = '';
  if (typeof body === 'string') {
    t.textContent = body;
  } else if (Array.isArray(body)) {
    body.forEach(function (pair) {
      var p = document.createElement('div');
      p.className = 'alert-reason';
      p.textContent = pair[0];
      t.appendChild(p);
      var ul = document.createElement('ul');
      ul.className = 'alert-files';
      pair[1].slice(0, 6).forEach(function (n) { var li = document.createElement('li'); li.textContent = n; ul.appendChild(li); });
      if (pair[1].length > 6) {
        var more = document.createElement('li');
        more.textContent = 'and ' + (pair[1].length - 6).toLocaleString() + ' more';
        ul.appendChild(more);
      }
      t.appendChild(ul);
    });
  }
  var btns = $('alert-btns');
  btns.textContent = '';
  (buttons || [{ label: 'OK', main: true }]).forEach(function (b) {
    var el = document.createElement('button');
    el.type = 'button';
    el.className = 'alert-btn' + (b.main ? ' is-main' : '');
    el.textContent = b.label;
    el.addEventListener('click', function () { wrap.hidden = true; if (b.fn) b.fn(); });
    btns.appendChild(el);
  });
  wrap.hidden = false;
  var main = btns.querySelector('.is-main') || btns.firstChild;
  if (main) main.focus();
}
var toastTimer = 0;
function toast(text, ms) {
  var t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { t.hidden = true; }, ms || 2600);
}

// ------------------------------------------------------------------ the secure address (DESIGN.md 4.7)
// The iPhone with PhotoBeam also serves this page over https with its own CA. On the plain page an image probe of the
// secure address tells whether this phone trusts that CA yet: if it does, the page moves there (where the share sheet
// can save straight to Photos); if not, an iPhone gets a one-time hint and a setup sheet. The probe is an image
// because connect-src is 'self' only; the server's CSP img-src allows the secure origin.
var IS_IOS = /iP(hone|ad|od)/.test(navigator.userAgent || '') ||
  (/Macintosh/.test(navigator.userAgent || '') && navigator.maxTouchPoints > 1);
var PROBE_MS = 4000;
var CARRY_MAX = 120000;     // characters of saved-item ids carried to the secure address in the URL fragment

function sessionFlag(key, v) {
  try {
    if (v === undefined) return sessionStorage.getItem('pb.' + key) === '1';
    if (v) sessionStorage.setItem('pb.' + key, '1'); else sessionStorage.removeItem('pb.' + key);
  } catch (e) { /* private mode */ }
  return false;
}
function securePort() { return S.tls && Number(S.tls.port) > 0 && Number(S.tls.port) < 65536 ? Number(S.tls.port) : 0; }
// The public name ("<id>.pb.marcusisthebest.org", a Let's Encrypt certificate every browser trusts) when the
// iPhone has one, else its own address (trusted only after the profile setup).
function publicHost() {
  var h = S.tls && S.tls.publicHost;
  return typeof h === 'string' && /^[a-z0-9]{10}\.pb\.marcusisthebest\.org$/.test(h) ? h : '';
}
function secureOrigin(host) {
  var port = securePort();
  return 'https://' + (host || location.hostname) + (port === 443 ? '' : ':' + port);
}
function probeSecure(host) {
  return new Promise(function (resolve) {
    if (!securePort()) { resolve(false); return; }
    var img = new Image();
    var done = false;
    var timer = setTimeout(function () { finish(false); }, PROBE_MS);
    function finish(ok) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      img.onload = img.onerror = null;
      resolve(ok);
    }
    img.onload = function () { finish(true); };
    img.onerror = function () { finish(false); };
    img.src = secureOrigin(host) + '/favicon.ico?probe=' + newJobId();
  });
}
function checkSecure() {
  if (location.protocol !== 'http:') { S.tlsState = 'secure'; return; }
  api('/api/tls', { timeout: 10000, noAuthRedirect: true }).then(function (t) {
    if (!t || typeof t.https !== 'boolean') return;
    S.tls = t;
    if (!t.https || !securePort()) { S.tlsState = 'coming'; return; }
    // probed on every load (one small image, silent). The public name needs no setup at all; the iPhone's own
    // address works once the profile is installed (only offered in the ... menu now).
    var pub = publicHost();
    (pub ? probeSecure(pub) : Promise.resolve(false)).then(function (ok) {
      if (ok) { S.tlsState = 'trusted'; S.secureHost = pub; goSecure(); return null; }
      return probeSecure().then(function (ok2) {
        if (ok2) { S.tlsState = 'trusted'; S.secureHost = ''; goSecure(); return; }
        S.tlsState = 'untrusted';
        sessionFlag('untrusted', true);
        retrySecure();
      });
    });
  }, function () { retrySecure(); /* an iPhone without the secure address: the plain flows stay */ });
}
// The secure name can fail for a moment (the device just moved networks and DNS still has the old address, or the
// certificate is still on its way), so keep trying: after 5 s, 15 s, 30 s, then every minute while this page is open.
function retrySecure() {
  if (location.protocol !== 'http:' || S.secureRetry) return;
  var delays = [5000, 15000, 30000];
  var n = S.secureTries || 0;
  S.secureTries = n + 1;
  S.secureRetry = setTimeout(function () {
    S.secureRetry = 0;
    if (document.hidden) { retrySecure(); return; }
    checkSecure();
  }, n < delays.length ? delays[n] : 60000);
}
// Moves to the secure address once nothing is running here. Its storage is separate (another origin), so the record
// of what this device has saved goes along in the URL fragment (never sent to the server), else every item there
// would look new again.
function goSecure() {
  if (runningJobs().length || S.share || (S.del && S.del.stage !== 'confirm' && S.del.stage !== 'result')) {
    setTimeout(goSecure, 2000);
    return;
  }
  location.replace(secureOrigin(S.secureHost) + location.pathname + location.search + carryHash());
}
function idBytes(id) {
  var hex = id.replace(/-/g, '');
  if (!/^[0-9A-F]{32}$/.test(hex)) return null;
  var out = '';
  for (var i = 0; i < 32; i += 2) out += String.fromCharCode(parseInt(hex.substr(i, 2), 16));
  return out;
}
function carryHash() {
  var parts = [];
  try {
    for (var k = 0; k < localStorage.length; k++) {
      var key = localStorage.key(k);
      var m = /^pb\.imported\.([0-9a-z]{1,32})$/.exec(key || '');
      if (!m) continue;
      var bin = '';
      JSON.parse(localStorage.getItem(key) || '[]').forEach(function (id) { var b = idBytes(String(id)); if (b) bin += b; });
      if (bin) parts.push(m[1] + '~' + btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
    }
  } catch (e) { return ''; }
  var h = parts.length ? '#pbcarry=' + parts.join('.') : '';
  return h.length <= CARRY_MAX ? h : '';
}
function absorbCarry() {
  var m = /^#pbcarry=([0-9a-zA-Z~._-]*)$/.exec(location.hash || '');
  if (!m) return;
  try { history.replaceState(null, '', location.pathname + location.search); } catch (e) { /* old browser */ }
  m[1].split('.').forEach(function (part) {
    var p = part.split('~');
    if (p.length !== 2 || !/^[0-9a-z]{1,32}$/.test(p[0])) return;
    var bin;
    try { bin = atob(p[1].replace(/-/g, '+').replace(/_/g, '/')); } catch (e) { return; }
    var key = 'pb.imported.' + p[0];
    try {
      var have = new Set(JSON.parse(localStorage.getItem(key) || '[]'));
      for (var i = 0; i + 16 <= bin.length; i += 16) {
        var hex = '';
        for (var j = 0; j < 16; j++) hex += (bin.charCodeAt(i + j) + 256).toString(16).slice(1).toUpperCase();
        have.add(hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20));
      }
      localStorage.setItem(key, JSON.stringify(Array.from(have)));
    } catch (e) { /* full or private mode */ }
  });
}
function setupAvailable() {
  return false;   // no certificate/profile prompts for people (2026-12-14); the plain save flows are the fallback
}
function setupAvailableOld() {
  return IS_IOS && location.protocol === 'http:' && !!S.tls && S.tlsState !== 'trusted';
}
function wantHint() {
  if (!setupAvailable() || pref('setupHint', '') === 'done') return;
  if (S.screen !== 'app') { S.hintWanted = true; return; }
  S.hintWanted = false;
  $('hint').hidden = false;
}
function hideHint() {
  setPref('setupHint', 'done');
  $('hint').hidden = true;
}
function fingerprintText(full) {
  var fp = (S.tls && S.tls.fingerprint) || '';
  if (!fp) return '';
  return 'Certificate fingerprint: ' + (full || fp.length <= 24 ? fp : fp.slice(0, 23) + ELLIPSIS);
}
function setupSheet(note) {
  hideHint();
  var name = S.deviceName;
  var fp = fingerprintText(false);
  openSheet({
    kind: 'setup', icon: 'share', title: 'Save straight to Photos',
    text: 'A one-time setup lets this device open PhotoBeam on ' + name + ' securely, then save many items at once.',
    steps: [
      { text: 'Download the profile.', button: { label: 'Download Profile', fn: downloadProfile } },
      { text: 'Open Settings, tap Profile Downloaded, then Install.',
        sub: 'iOS asks for your passcode and says Not Verified. That is expected for a personal profile.' },
      { text: 'In Settings > General > About > Certificate Trust Settings, turn on PhotoBeam ' + name + ' CA.' },
      { text: 'Come back here and tap Done.' }
    ],
    notes: note ? [note] : [],
    fp: fp,
    actions: [{ label: note ? 'Try Again' : 'Done', style: 'solid', keep: true, fn: setupDone }],
    cancel: 'Cancel'
  });
}
function downloadProfile() {
  var path = (S.tls && /^\/[A-Za-z0-9._-]+$/.test(S.tls.profile || '')) ? S.tls.profile : '/PhotoBeam.mobileconfig';
  fetch(path, { credentials: 'same-origin', cache: 'no-store' }).then(function (res) {
    if (res.status === 503) {
      setupSheet(cap(otherName()) + ' is still making its certificate. Try again in a minute.');
      return;
    }
    if (!res.ok) { setupSheet("The profile isn't available. Try again in a minute."); return; }
    location.href = path;   // Safari asks whether to allow the profile download
  }, function () {
    setupSheet("Can't reach " + otherName() + '.');
  });
}
function setupDone() {
  api('/api/tls', { timeout: 10000, noAuthRedirect: true }).then(function (t) {
    S.tls = t;
    if (!t || !t.https || !securePort()) {
      setupSheet(cap(otherName()) + " isn't ready for this yet. Try again in a minute.");
      return null;
    }
    return probeSecure().then(function (ok) {
      if (!ok) { setupSheet('Not trusted yet. Check step 3.'); return; }
      S.tlsState = 'trusted';
      sessionFlag('untrusted', false);
      openSheet({ kind: 'setup', icon: 'done', title: 'All set', wait: 'Switching to the secure address' + ELLIPSIS, cancel: 'Close' });
      goSecure();
    });
  }, function () {
    setupSheet("Can't reach " + otherName() + '.');
  });
}

// ------------------------------------------------------------------ order
function setOrder(o) {
  if (S.order === o) return;
  S.order = o;
  setPref('order', o);
  if (S.lib) renderView(false);
}

// ------------------------------------------------------------------ events
function onKey(e) {
  if (!$('alert').hidden) {
    if (e.key === 'Escape') { e.preventDefault(); $('alert').hidden = true; }
    return;
  }
  if (S.sheet) {
    if (e.key === 'Escape') { e.preventDefault(); cancelSheet(); }
    return;
  }
  if (S.v) {
    if (e.key === 'Escape') { e.preventDefault(); closeViewer(); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); vStep(-1); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); vStep(1); }
    return;
  }
  if (S.screen !== 'app') return;
  var tag = e.target && e.target.tagName;
  if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') return;
  if (S.select && (e.ctrlKey || e.metaKey) && (e.key === 'a' || e.key === 'A')) { e.preventDefault(); setSel(new Set(S.view)); return; }
  if (e.key === 'Escape' && S.select) setSelecting(false);
}
function bindUI() {
  S.touch = window.matchMedia('(pointer: coarse)').matches;
  thumbIO = new IntersectionObserver(onThumbIntersect, { rootMargin: '500px 0px' });

  $('album-btn').addEventListener('click', albumSheet);
  $('btn-select').addEventListener('click', function () { setSelecting(!S.select); });
  $('btn-more').addEventListener('click', moreSheet);
  $('btn-add').addEventListener('click', function () { $('file-pick').click(); });
  $('file-pick').addEventListener('change', function () {
    var files = Array.prototype.slice.call(this.files || []);
    this.value = '';
    onFilesChosen(files);
  });
  $('sel-all').addEventListener('click', selectAllToggle);
  $('save-big').addEventListener('click', onSaveBig);
  $('sel-delete').addEventListener('click', function () { askDelete(selectedInView()); });

  var days = $('days');
  days.addEventListener('click', function (e) {
    var pick = e.target.closest('.day-pick');
    if (pick) { selectDay(pick.closest('.day').dataset.key); return; }
    var t = e.target.closest('.tile');
    if (!t) return;
    if (Date.now() - S.dragEnded < 400) return;
    var id = t.dataset.id;
    if (S.select) toggleOne(id, e);
    else openViewer(S.view, S.index.get(id) || 0, 'browse');
  });
  days.addEventListener('pointerdown', onGridDown);
  window.addEventListener('pointermove', onGridMove);
  window.addEventListener('pointerup', onGridUp);
  window.addEventListener('pointercancel', onGridUp);
  // once a selection drag has started, the finger must not scroll the page (iOS still scrolls on touchmove)
  days.addEventListener('touchmove', function (e) { if (drag && drag.on) e.preventDefault(); }, { passive: false });

  var stage = $('v-stage');
  stage.addEventListener('pointerdown', vDown);
  stage.addEventListener('pointermove', vMove);
  stage.addEventListener('pointerup', vUp);
  stage.addEventListener('pointercancel', vUp);
  $('v-close').addEventListener('click', closeViewer);
  $('v-prev').addEventListener('click', function () { vStep(-1); });
  $('v-next').addEventListener('click', function () { vStep(1); });
  $('v-save').addEventListener('click', function () { if (S.v) saveItems([S.v.list[S.v.i]]); });
  $('v-delete').addEventListener('click', function () { if (S.v) askDelete([S.v.list[S.v.i]]); });
  $('v-done').addEventListener('click', vDone);
  $('v-skip').addEventListener('click', vSkip);

  $('sheet-cancel').addEventListener('click', cancelSheet);
  $('sheet').addEventListener('click', function (e) { if (e.target === this) cancelSheet(); });
  $('offer-keep').addEventListener('click', hideOffer);
  $('hint-later').addEventListener('click', hideHint);
  $('hint-setup').addEventListener('click', function () { setupSheet(); });
  $('sheet-fp').addEventListener('click', function () {
    var full = fingerprintText(true);
    this.textContent = this.textContent === full ? fingerprintText(false) : full;
  });
  $('offer-delete').addEventListener('click', offerSheet);

  $('drawer-hide').addEventListener('click', closeDrawer);
  $('status-job').addEventListener('click', openDrawer);
  $('card-retry').addEventListener('click', function () { startPairing(); });

  document.addEventListener('keydown', onKey);
  // computers: drop files anywhere to add them
  window.addEventListener('dragenter', function (e) {
    if (!hasFiles(e)) return;
    e.preventDefault();
    if (S.screen === 'app') showDrop();
  });
  window.addEventListener('dragover', function (e) {
    if (!hasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = canUpload() ? 'copy' : 'none';
    if (S.screen === 'app') showDrop();
  });
  $('drop').addEventListener('dragleave', function (e) {
    if (!e.relatedTarget || !this.contains(e.relatedTarget)) hideDrop();
  });
  window.addEventListener('drop', function (e) {
    if (!hasFiles(e)) return;
    e.preventDefault();
    hideDrop();
    if (!canUpload()) return;
    filesFromDrop(e.dataTransfer).then(onFilesChosen);
  });

  var relayoutRaf = 0, lastW = 0, lastH = 0;
  function relayout() {
    if (relayoutRaf) return;
    relayoutRaf = requestAnimationFrame(function () {
      relayoutRaf = 0;
      var w = $('days').clientWidth, h = window.innerHeight;
      if (!S.groups.length || (w === lastW && (h < 560) === (lastH < 560))) { lastW = w; lastH = h; return; }
      lastW = w;
      lastH = h;
      var a = scrollAnchor();
      layoutGroups();
      restoreAnchor(a);
    });
  }
  new ResizeObserver(relayout).observe($('days'));
  window.addEventListener('resize', relayout);

  document.addEventListener('visibilitychange', function () { if (!document.hidden && S.screen !== 'pair') pollSoon(0); });
  window.addEventListener('beforeunload', function (e) {
    if (runningJobs().length) { e.preventDefault(); e.returnValue = ''; }
  });
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
})();
