'use strict';
let offlineStatus = 'Requires localhost or HTTPS with service workers';
if ('serviceWorker' in navigator) {
  offlineStatus = 'Preparing';
  navigator.serviceWorker.register('workspace-sw.js', {scope:'./workspace.html'})
    .then(() => navigator.serviceWorker.ready)
    .then(() => { offlineStatus = 'Ready'; })
    .catch(() => { offlineStatus = 'Cache unavailable'; });
}
const el = id => document.getElementById(id);
const key = 'fsr.notebook.v1';
const notes = new Map();
let db, opened = [], active, urls = [], pending = 0;
const failed = new Set();
let prefs = {theme:'dark', size:'16', restore:true};
try { prefs = {...prefs, ...JSON.parse(localStorage.getItem(key) || '{}')}; }
catch { warn('Preferences unavailable. Using defaults.'); }

function warn(message) {
  el('warning').hidden = false;
  el('warning').textContent = message;
}
function remember() {
  document.documentElement.dataset.theme = prefs.theme;
  document.documentElement.dataset.size = prefs.size;
  try {
    localStorage.setItem(key, JSON.stringify({
      theme:prefs.theme, size:prefs.size, restore:prefs.restore,
      opened:prefs.restore ? opened : [], active:prefs.restore ? active : null
    }));
  } catch { warn('Tab preferences could not be saved.'); }
}
function write(note, deleting=false) {
  if (!db) {
    failed.add(note.id);
    warn('Storage unavailable. Export your work before leaving.');
    return;
  }
  const version = note.version++;
  const copy = {...note, images:note.images.slice()};
  pending++;
  el('status').textContent = 'Saving…';
  const tx = db.transaction('notes','readwrite');
  const store = tx.objectStore('notes');
  const read = store.get(note.id);
  read.onsuccess = () => {
    if ((read.result?.version || 0) !== version) return tx.abort();
    if (deleting) store.delete(note.id);
    else store.put(copy);
  };
  tx.onabort = () => {
    pending--;
    failed.add(note.id);
    el('status').textContent = 'Unsaved changes';
    warn('Storage error or a change in another window. Export unsaved notes before reloading.');
  };
  tx.oncomplete = () => {
    pending--;
    if (deleting) {
      notes.delete(note.id);
      closeTab(note.id);
    }
    if (!pending && !failed.size) el('status').textContent = 'Saved locally';
  };
}
window.addEventListener('beforeunload', e => {
  if (pending || failed.size) { e.preventDefault(); e.returnValue = true; }
});
function button(text, action, current=false) {
  const b = document.createElement('button');
  b.textContent = text;
  b.onclick = action;
  if (current) b.setAttribute('aria-current','true');
  return b;
}
function showLists() {
  el('library').replaceChildren();
  el('tabs').replaceChildren();
  for (const n of notes.values()) {
    const label = n.title.trim() || 'Untitled note';
    if (label.toLowerCase().includes(el('search').value.toLowerCase()))
      el('library').append(button(label, () => select(n.id), active === n.id));
  }
  for (const id of opened) {
    const label = notes.get(id).title.trim() || 'Untitled note';
    const tab = document.createElement('div');
    const close = button('×', () => closeTab(id));
    close.setAttribute('aria-label','Close ' + label);
    tab.append(button(label, () => select(id), active === id), close);
    el('tabs').append(tab);
  }
}
function closeTab(id) {
  opened = opened.filter(x => x !== id);
  select(active === id ? opened.at(-1) : active);
}
function select(id) {
  active = id;
  const n = notes.get(id);
  if (n && !opened.includes(id)) opened.push(id);
  showLists();
  el('tabs').querySelector('[aria-current]')?.scrollIntoView({block:'nearest', inline:'nearest'});
  remember();
  el('editor').hidden = !n;
  el('saveFile').disabled = el('remove').disabled = !n;
  urls.forEach(url => URL.revokeObjectURL(url));
  urls = [];
  el('images').replaceChildren();
  if (!n) { el('status').textContent = 'Open a note or create a new one'; return; }
  el('title').value = n.title;
  el('body').value = n.body;
  el('status').textContent = failed.size ? 'Unsaved changes' : pending ? 'Saving…' : 'Saved locally';
  n.images.forEach((file,i) => {
    const figure = document.createElement('figure');
    const img = document.createElement('img');
    const link = document.createElement('a');
    img.src = link.href = URL.createObjectURL(file);
    urls.push(img.src);
    img.alt = link.download = link.textContent = file.name;
    figure.append(img,link,button('Remove', () => {
      if (!confirm('Remove this image?')) return;
      n.images.splice(i,1);
      write(n);
      select(id);
    }));
    el('images').append(figure);
  });
}
function create() {
  const n = {id:crypto.getRandomValues(new Uint32Array(4)).join('-'),title:'',body:'',images:[],version:0};
  notes.set(n.id,n);
  write(n);
  select(n.id);
  el('title').focus();
}
el('add').disabled = true;
el('add').onclick = create;
el('search').oninput = showLists;
for (const field of ['title','body']) el(field).oninput = () => {
  const n = notes.get(active);
  n[field] = el(field).value;
  if (field === 'title') showLists();
  write(n);
};
el('attach').onclick = () => el('file').click();
el('file').onchange = () => {
  const f = el('file').files[0];
  el('file').value = '';
  if (!f) return;
  if (!['image/png','image/jpeg','image/webp'].includes(f.type) || f.size > 5242880)
    return warn('Choose a PNG, JPEG or WebP up to 5 MiB.');
  const n = notes.get(active);
  n.images.push(f);
  write(n);
  select(active);
};
el('remove').onclick = () => {
  if (confirm('Permanently delete this note and its images?')) write(notes.get(active),true);
};
el('saveFile').onclick = () => {
  const n = notes.get(active);
  const a = document.createElement('a');
  a.download = 'FSR-note.txt';
  a.href = URL.createObjectURL(new Blob([n.title,'\n\n',n.body], {type:'text/plain'}));
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href),1000);
};
el('prefs').onclick = () => el('settings').showModal();
for (const k of ['theme','size','restore']) {
  const prop = k === 'restore' ? 'checked' : 'value';
  el(k)[prop] = prefs[k];
  el(k).onchange = () => { prefs[k] = el(k)[prop]; remember(); };
}
el('health').onclick = async () => {
  const lines = ['Offline workspace: '+offlineStatus, 'Database: '+(db?'Connected':'Unavailable'), 'Pending saves: '+pending,
    'Unsaved notes: '+failed.size, 'Notes: '+notes.size, 'Open tabs: '+opened.length];
  try {
    const {usage,quota} = await navigator.storage.estimate();
    lines.push('Site storage: '+(usage/1048576).toFixed(1)+' / '+Math.round(quota/1048576)+' MiB');
  } catch { lines.push('Storage estimate unavailable'); }
  el('report').textContent = lines.join('\n');
  el('diagnostics').showModal();
};
function init(rows) {
  rows.forEach(n => notes.set(n.id,n));
  opened = prefs.restore && Array.isArray(prefs.opened) ? prefs.opened.filter(id => notes.has(id)) : [];
  el('add').disabled = false;
  select(opened.includes(prefs.active) ? prefs.active : opened.at(-1));
}
function offline() {
  db = null;
  init([]);
  warn('Temporary mode. Browser storage unavailable. Export before leaving.');
}
try {
  const req = indexedDB.open('fsr.notebook',1);
  req.onupgradeneeded = () => req.result.createObjectStore('notes',{keyPath:'id'});
  req.onerror = offline;
  req.onsuccess = () => {
    db = req.result;
    const read = db.transaction('notes').objectStore('notes').getAll();
    read.onsuccess = () => init(read.result);
    read.onerror = offline;
  };
} catch { offline(); }
