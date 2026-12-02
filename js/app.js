/* KEYORA — standalone static version
   Security: master password -> PBKDF2 (210k, SHA-256) -> AES-256-GCM.
   Vault JSON is encrypted in the browser before it ever reaches localStorage.
   Demo credentials below are FICTIONAL demo data only — never real passwords.
   They exist only in memory at first setup and are encrypted before storage.
*/
const $ = (s, el=document) => el.querySelector(s);
const $$ = (s, el=document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const uid = () => 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2,8);
const LS_KEY = 'keyora_vault_v1';
const LS_GEN = 'keyora_gen_history_v1';

let masterKey = null;      // CryptoKey, in memory only — cleared on lock
let vault = null;          // decrypted vault object, in memory only
let currentPage = 'dashboard';
let vaultCategory = 'All';
let vaultQuery = '';
let editingLoginId = null, editingNoteId = null, editingCardId = null;
let genPassword = '';

/* ---------- crypto helpers ---------- */
function bufToB64(buf){ const b = new Uint8Array(buf); let s=''; for(let i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return btoa(s); }
function b64ToBuf(b64){ const s=atob(b64); const b=new Uint8Array(s.length); for(let i=0;i<s.length;i++) b[i]=s.charCodeAt(i); return b.buffer; }
async function deriveKey(password, saltB64){
  const salt = b64ToBuf(saltB64);
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:210000, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
}
async function encryptWithKey(key, plaintext){
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({name:'AES-GCM', iv}, key, new TextEncoder().encode(plaintext));
  return { iv: bufToB64(iv), data: bufToB64(ct) };
}
async function decryptWithKey(key, ivB64, dataB64){
  const pt = await crypto.subtle.decrypt({name:'AES-GCM', iv: new Uint8Array(b64ToBuf(ivB64))}, key, b64ToBuf(dataB64));
  return new TextDecoder().decode(pt);
}
function loadStored(){ try { return JSON.parse(localStorage.getItem(LS_KEY)); } catch { return null; } }

/* ---------- demo data (fictional, encrypted at runtime) ---------- */
function demoVault(profileName){
  const now = Date.now();
  const d = (days) => new Date(now - days*86400000).toISOString();
  // Reused pair: LinkedIn + Dropbox share the same demo password on purpose,
  // so Security Center can demonstrate reused-password detection.
  const reusedDemo = 'Demo-Reused-2026!';
  return {
    profile: { name: profileName || 'Yanto', email: 'yanto@example.com' },
    settings: { autoLockMinutes: 5, clipboardClear: true, weakWarnings: true, breachAlerts: true },
    logins: [
      { id: uid(), site:'GitHub', url:'github.com', username:'lantaskenapa', password:'Demo-Gh-9f3kQ!x', category:'Work', notes:'Personal projects and KEYORA.', favorite:true, createdAt:d(2), updatedAt:d(2) },
      { id: uid(), site:'Gmail', url:'mail.google.com', username:'yanto@gmail.com', password:'Demo-Gm-7h2Lp#zQ', category:'Work', notes:'Main inbox.', favorite:true, createdAt:d(5), updatedAt:d(5) },
      { id: uid(), site:'Netflix', url:'netflix.com', username:'yanto@gmail.com', password:'Demo-Nf-4t8Wk$mN', category:'Entertainment', notes:'Family plan.', favorite:false, createdAt:d(9), updatedAt:d(9) },
      { id: uid(), site:'Amazon', url:'amazon.com', username:'yanto@gmail.com', password:'Demo-Am-6q1Zr!vB', category:'Shopping', notes:'Prime account.', favorite:false, createdAt:d(12), updatedAt:d(12) },
      { id: uid(), site:'LinkedIn', url:'linkedin.com', username:'yanto', password:reusedDemo, category:'Work', notes:'Reused password — change me!', favorite:false, createdAt:d(15), updatedAt:d(15) },
      { id: uid(), site:'Dropbox', url:'dropbox.com', username:'yanto@gmail.com', password:reusedDemo, category:'Work', notes:'Reused password — change me!', favorite:false, createdAt:d(15), updatedAt:d(15) },
      { id: uid(), site:'Spotify', url:'spotify.com', username:'yanto', password:'Demo-Sp-8d5Yt#kL', category:'Entertainment', notes:'Premium.', favorite:true, createdAt:d(20), updatedAt:d(20) },
      { id: uid(), site:'Instagram', url:'instagram.com', username:'@yanto', password:'sunshine123', category:'Social', notes:'Weak password — change me!', favorite:false, createdAt:d(22), updatedAt:d(22) },
      { id: uid(), site:'Notion', url:'notion.so', username:'yanto@gmail.com', password:'Demo-No-3w9Hx!pS', category:'Work', notes:'Notes and planning.', favorite:false, createdAt:d(28), updatedAt:d(28) },
      { id: uid(), site:'Figma', url:'figma.com', username:'yanto@gmail.com', password:'Demo-Fg-5m2Kq#wD', category:'Work', notes:'Design files.', favorite:false, createdAt:d(33), updatedAt:d(33) },
    ],
    notes: [
      { id: uid(), title:'Wi-Fi — Home', content:'Network: Home-5G\nPassword is stored in the vault under “Home Wi-Fi”. Router admin: 192.168.1.1', color:'#ede9ff', createdAt:d(4) },
      { id: uid(), title:'Travel checklist', content:'Passport, charger, headphones, travel insurance number, hotel confirmation.', color:'#d1fae5', createdAt:d(11) },
      { id: uid(), title:'Gift ideas', content:'Mum — book. Dad — coffee beans. Keep receipts for returns.', color:'#fce7f3', createdAt:d(18) },
    ],
    cards: [
      { id: uid(), name:'Everyday Card', holder:'YANTO', number:'4242424242424242', expiry:'08/28', cvv:'123', brand:'Visa', color:'cc-1' },
      { id: uid(), name:'Travel Card', holder:'YANTO', number:'5555555555554444', expiry:'11/27', cvv:'456', brand:'Mastercard', color:'cc-2' },
    ],
    identity: { firstName:'Yanto', lastName:'', email:'yanto@example.com', phone:'+62 812-0000-0000', address:'Jakarta, Indonesia', dob:'', passport:'' },
  };
}

/* ---------- vault lifecycle ---------- */
async function setupVault(password, profileName){
  const salt = bufToB64(crypto.getRandomValues(new Uint8Array(16)));
  masterKey = await deriveKey(password, salt);
  const verifier = await encryptWithKey(masterKey, 'KEYORA-VERIFIER');
  vault = demoVault(profileName);
  await saveVault(salt, verifier);
  localStorage.setItem(LS_KEY + ':salt', salt);
  startAutoLock(); showApp();
}
async function unlockVault(password){
  const stored = loadStored();
  if(!stored) return false;
  try{
    const key = await deriveKey(password, stored.salt);
    const check = await decryptWithKey(key, stored.verifier.iv, stored.verifier.data);
    if(check !== 'KEYORA-VERIFIER') return false;
    masterKey = key;
    vault = JSON.parse(await decryptWithKey(key, stored.iv, stored.data));
    startAutoLock(); showApp(); return true;
  }catch{ return false; }
}
async function saveVault(salt, verifier){
  const stored = loadStored();
  const s = salt || stored?.salt;
  const v = verifier || stored?.verifier;
  const enc = await encryptWithKey(masterKey, JSON.stringify(vault));
  localStorage.setItem(LS_KEY, JSON.stringify({ salt:s, verifier:v, iv:enc.iv, data:enc.data }));
}
function lock(){
  masterKey = null; vault = null; genPassword='';
  clearTimeout(autoLockTimer);
  $('#app').style.display='none';
  $('#lockScreen').classList.add('open');
  $('#unlockError').classList.remove('show');
  $('#unlockPassword').value='';
  refreshLockScreen(); lucide.createIcons();
}
let autoLockTimer = null;
function startAutoLock(){
  clearTimeout(autoLockTimer);
  const mins = vault?.settings?.autoLockMinutes ?? 5;
  if(!mins || mins <= 0) return;
  autoLockTimer = setTimeout(lock, mins*60000);
}
function resetAutoLock(){ if(masterKey) startAutoLock(); }
['click','keydown'].forEach(ev => document.addEventListener(ev, resetAutoLock, {passive:true}));

/* ---------- password strength ---------- */
function passwordStrength(pw){
  if(!pw) return 0;
  let s = 0;
  if(pw.length >= 8) s += 20; if(pw.length >= 12) s += 15; if(pw.length >= 16) s += 10;
  if(/[a-z]/.test(pw)) s += 12; if(/[A-Z]/.test(pw)) s += 13;
  if(/[0-9]/.test(pw)) s += 15; if(/[^A-Za-z0-9]/.test(pw)) s += 15;
  if(/^(123|password|qwerty|sunshine|letmein)/i.test(pw)) s = Math.min(s, 25);
  return Math.min(100, s);
}
function strengthLabel(score){ return score >= 80 ? 'Strong' : score >= 50 ? 'Good' : score >= 30 ? 'Fair' : 'Weak'; }
function isWeak(l){ return passwordStrength(l.password) < 50; }
function reusedGroups(){
  const map = {};
  vault.logins.forEach(l => { (map[l.password] = map[l.password] || []).push(l); });
  return Object.values(map).filter(g => g.length > 1);
}
function securityScore(){
  let score = 100;
  vault.logins.forEach(l => { if(isWeak(l)) score -= 14; });
  reusedGroups().forEach(g => { score -= (g.length - 1) * 8; });
  if(vault.logins.length === 0) score = 100;
  return Math.max(5, Math.min(100, score));
}
function siteInitial(site){ return (site||'?').trim().charAt(0).toUpperCase(); }
function siteColor(site){
  const colors = ['#7c5cff','#3b82f6','#10b981','#ec4899','#f59e0b','#14b8a6','#a78bfa','#ef4444'];
  let h=0; for(const c of (site||'')) h=(h*31 + c.charCodeAt(0))%997;
  return colors[h % colors.length];
}
function timeAgo(iso){
  const days = Math.round((Date.now() - new Date(iso).getTime())/86400000);
  if(days <= 0) return 'Today'; if(days === 1) return 'Yesterday'; if(days < 30) return days + 'd ago';
  return Math.round(days/30) + 'mo ago';
}
function toast(msg){
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  setTimeout(()=>t.classList.remove('show'), 2200);
}
async function copyText(text, msg){
  try{ await navigator.clipboard.writeText(text); }
  catch{ const ta=document.createElement('textarea'); ta.value=text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
  toast(msg || 'Copied to clipboard');
  if(vault?.settings?.clipboardClear){ setTimeout(()=>{ navigator.clipboard?.writeText('').catch(()=>{}); }, 30000); }
}
function refreshIcons(){ if(window.lucide) lucide.createIcons(); }

/* ---------- navigation ---------- */
const PAGES = {
  dashboard:{title:'Good morning', sub:'Here is your security at a glance.'},
  vault:{title:'Password Vault', sub:'All your logins, safe and searchable.'},
  generator:{title:'Password Generator', sub:'Create strong, unique passwords.'},
  security:{title:'Security Center', sub:'Find weak and reused passwords.'},
  notes:{title:'Secure Notes', sub:'Private notes, encrypted with your vault.'},
  cards:{title:'Credit Cards', sub:'Your cards, stored securely.'},
  identity:{title:'Identity', sub:'Personal details for filling forms.'},
  favorites:{title:'Favorites', sub:'Your starred logins and notes.'},
  settings:{title:'Settings', sub:'Profile, security and preferences.'},
};
function showPage(name){
  currentPage = name;
  $$('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.page === name));
  $$('.page').forEach(p => p.classList.toggle('active', p.id === 'page-' + name));
  const meta = PAGES[name];
  const hour = new Date().getHours();
  const greet = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';
  $('#pageTitle').textContent = name === 'dashboard' ? greet + ', ' + (vault.profile.name || 'there') + ' 👋' : meta.title;
  $('#pageSub').textContent = meta.sub;
  $('#sidebar').classList.remove('open');
  renderPage(name); refreshIcons(); window.scrollTo({top:0});
}
function renderPage(name){
  if(name==='dashboard') renderDashboard();
  if(name==='vault') renderVault();
  if(name==='security') renderSecurity();
  if(name==='notes') renderNotes();
  if(name==='cards') renderCards();
  if(name==='identity') renderIdentity();
  if(name==='favorites') renderFavorites();
  if(name==='settings') renderSettings();
}
function loginRow(l, showCat){
  const weak = isWeak(l);
  return `<div class="list-row">
    <div class="site-ico" style="background:${siteColor(l.site)}">${esc(siteInitial(l.site))}</div>
    <div class="row-main"><b>${esc(l.site)}</b><span>${esc(l.username)}${showCat ? ' · ' + esc(l.category) : ''}</span></div>
    ${weak ? '<span class="pill pill-red">Weak</span>' : '<span class="pill pill-green">Strong</span>'}
    <button class="icon-btn" title="Copy password" onclick="copyLoginPassword('${l.id}')"><i data-lucide="copy"></i></button>
    <button class="icon-btn ${l.favorite?'fav-active':''}" title="Favorite" onclick="toggleFavorite('${l.id}')"><i data-lucide="star"></i></button>
    <button class="icon-btn" title="Details" onclick="openLoginModal('${l.id}')"><i data-lucide="chevron-right"></i></button>
  </div>`;
}

/* ---------- dashboard ---------- */
function renderDashboard(){
  const total = vault.logins.length;
  const weak = vault.logins.filter(isWeak).length;
  const strong = total - weak;
  const reused = reusedGroups().reduce((n,g)=>n+g.length,0);
  const score = securityScore();
  $('#statTotal').textContent = total;
  $('#statStrong').textContent = strong;
  $('#statWeak').textContent = weak;
  $('#statReused').textContent = reused;
  $('#scoreNumber').textContent = score;
  const circ = 2*Math.PI*56;
  const fg = $('#scoreRing');
  fg.style.strokeDasharray = circ; fg.style.strokeDashoffset = circ - (circ*score/100);
  $('#scoreLabel').textContent = score >= 80 ? 'Excellent' : score >= 60 ? 'Good' : 'Needs attention';
  const recent = [...vault.logins].sort((a,b)=> new Date(b.createdAt)-new Date(a.createdAt)).slice(0,4);
  $('#recentList').innerHTML = recent.map(l=>loginRow(l,true)).join('') || '<div class="empty">No logins yet.</div>';
  const recs = [];
  if(weak) recs.push({icon:'alert-triangle', cls:'ico-amber', text:`You have ${weak} weak password${weak>1?'s':''}. Generate stronger ones in the Generator.`});
  if(reused) recs.push({icon:'copy', cls:'ico-red', text:`${reused} logins share a password. Give each account a unique password.`});
  if(!weak && !reused) recs.push({icon:'shield-check', cls:'ico-mint', text:'Nice work — no weak or reused passwords found.'});
  recs.push({icon:'lock', cls:'ico-purple', text:'Auto-lock is ' + (vault.settings.autoLockMinutes ? `on (${vault.settings.autoLockMinutes} min)` : 'off') + '. Change it in Settings.'});
  $('#recList').innerHTML = recs.map(r=>`<div class="list-row"><div class="ico ${r.cls}" style="width:38px;height:38px;border-radius:10px;display:grid;place-items:center"><i data-lucide="${r.icon}"></i></div><div class="row-main"><span style="color:var(--text);font-size:14px">${esc(r.text)}</span></div></div>`).join('');
  refreshIcons();
}

/* ---------- vault ---------- */
function renderVault(){
  const cats = ['All', ...new Set(vault.logins.map(l=>l.category))];
  $('#catChips').innerHTML = cats.map(c=>`<button class="chip ${vaultCategory===c?'active':''}" onclick="setCategory('${esc(c)}')">${esc(c)}</button>`).join('');
  const q = vaultQuery.toLowerCase();
  const list = vault.logins.filter(l =>
    (vaultCategory==='All' || l.category===vaultCategory) &&
    (!q || l.site.toLowerCase().includes(q) || l.username.toLowerCase().includes(q) || l.url.toLowerCase().includes(q))
  ).sort((a,b)=> a.site.localeCompare(b.site));
  $('#vaultCount').textContent = list.length + ' account' + (list.length===1?'':'s');
  $('#vaultList').innerHTML = list.length ? list.map(l=>loginRow(l,true)).join('')
    : '<div class="empty"><i data-lucide="search-x"></i><p>No accounts match. Try a different search or category.</p></div>';
  refreshIcons();
}
function setCategory(c){ vaultCategory=c; renderVault(); }
function onVaultSearch(v){ vaultQuery=v; renderVault(); }

/* ---------- generator ---------- */
function genChars(){
  let chars='';
  if($('#genLower').checked) chars+='abcdefghijklmnopqrstuvwxyz';
  if($('#genUpper').checked) chars+='ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if($('#genNumbers').checked) chars+='0123456789';
  if($('#genSymbols').checked) chars+='!@#$%^&*()-_=+[]{};:,.<>?';
  return chars || 'abcdefghijklmnopqrstuvwxyz';
}
function generatePassword(){
  const len = parseInt($('#genLength').value, 10);
  const chars = genChars();
  const arr = new Uint32Array(len);
  crypto.getRandomValues(arr);
  genPassword = [...arr].map(n=>chars[n % chars.length]).join('');
  $('#genLengthLabel').textContent = len + ' characters';
  $('#genOutput').textContent = genPassword;
  const s = passwordStrength(genPassword);
  $('#genStrengthBar').style.width = s + '%';
  $('#genStrengthLabel').textContent = strengthLabel(s) + ' · ' + s + '/100';
  $('#genStrengthLabel').className = 'pill ' + (s>=80?'pill-green':s>=50?'pill-amber':'pill-red');
  const hist = JSON.parse(localStorage.getItem(LS_GEN)||'[]');
  hist.unshift({pw:genPassword, at:new Date().toISOString()});
  localStorage.setItem(LS_GEN, JSON.stringify(hist.slice(0,5)));
  $('#genHistory').innerHTML = hist.slice(0,5).map(h=>`<div class="list-row"><div class="row-main"><span class="mono" style="color:var(--text)">${esc(h.pw)}</span></div><button class="icon-btn" onclick="copyText('${esc(h.pw)}','Copied')"><i data-lucide="copy"></i></button></div>`).join('');
  refreshIcons();
}

/* ---------- security center ---------- */
function renderSecurity(){
  const score = securityScore();
  $('#secScore').textContent = score + '/100';
  const circ = 2*Math.PI*56;
  const fg = $('#secRing'); fg.style.strokeDasharray = circ; fg.style.strokeDashoffset = circ - (circ*score/100);
  const weakList = vault.logins.filter(isWeak);
  const reused = reusedGroups().flat();
  $('#weakList').innerHTML = weakList.length ? weakList.map(l=>`<div class="list-row"><div class="site-ico" style="background:${siteColor(l.site)}">${esc(siteInitial(l.site))}</div><div class="row-main"><b>${esc(l.site)}</b><span>${esc(l.username)} · ${strengthLabel(passwordStrength(l.password))} password</span></div><button class="btn btn-ghost btn-sm" onclick="fixLogin('${l.id}')">Fix it</button></div>`).join('') : '<div class="empty">No weak passwords. 🎉</div>';
  $('#reusedList').innerHTML = reused.length ? reused.map(l=>`<div class="list-row"><div class="site-ico" style="background:${siteColor(l.site)}">${esc(siteInitial(l.site))}</div><div class="row-main"><b>${esc(l.site)}</b><span>${esc(l.username)} · shared with ${reusedGroups().find(g=>g.includes(l)).length-1} other account(s)</span></div><button class="btn btn-ghost btn-sm" onclick="fixLogin('${l.id}')">Change</button></div>`).join('') : '<div class="empty">No reused passwords. 🎉</div>';
  $('#weakCount').textContent = weakList.length;
  $('#reusedCount').textContent = reused.length;
  refreshIcons();
}
function fixLogin(id){
  const l = vault.logins.find(x=>x.id===id); if(!l) return;
  showPage('generator'); generatePassword();
  toast('Generated a new password — save it to ' + l.site + ' from the Vault');
  setTimeout(()=>openLoginModal(id), 350);
}

/* ---------- notes / cards / identity / favorites ---------- */
function renderNotes(){
  $('#notesGrid').innerHTML = vault.notes.map(n=>`<div class="card note-card" style="border-left-color:${esc(n.color)}"><h3>${esc(n.title)}</h3><p class="muted" style="white-space:pre-wrap;margin-top:8px">${esc(n.content)}</p><div style="display:flex;gap:8px;margin-top:14px"><button class="btn btn-ghost btn-sm" onclick="openNoteModal('${n.id}')">Edit</button><button class="btn btn-danger btn-sm" onclick="deleteNote('${n.id}')">Delete</button></div></div>`).join('') || '<div class="empty">No secure notes yet.</div>';
  refreshIcons();
}
function renderCards(){
  $('#cardsGrid').innerHTML = vault.cards.map(c=>`<div class="cc ${esc(c.color)}"><div style="display:flex;justify-content:space-between"><b>${esc(c.brand)}</b><span>${esc(c.name)}</span></div><b>•••• •••• •••• ${esc(c.number.slice(-4))}</b><div style="display:flex;justify-content:space-between"><small>${esc(c.holder)}</small><small>EXP ${esc(c.expiry)}</small></div><div style="display:flex;gap:8px;margin-top:12px"><button class="btn btn-ghost btn-sm" style="background:rgba(255,255,255,.9)" onclick="copyText('${esc(c.number)}','Card number copied')">Copy number</button><button class="btn btn-ghost btn-sm" style="background:rgba(255,255,255,.9)" onclick="openCardModal('${c.id}')">Edit</button><button class="btn btn-ghost btn-sm" style="background:rgba(255,255,255,.9)" onclick="deleteCard('${c.id}')">Delete</button></div></div>`).join('') || '<div class="empty">No cards yet.</div>';
  refreshIcons();
}
function renderIdentity(){
  const idn = vault.identity;
  $('#idFirst').value = idn.firstName||''; $('#idLast').value = idn.lastName||'';
  $('#idEmail').value = idn.email||''; $('#idPhone').value = idn.phone||'';
  $('#idAddress').value = idn.address||''; $('#idDob').value = idn.dob||'';
}
function renderFavorites(){
  const favs = vault.logins.filter(l=>l.favorite);
  $('#favList').innerHTML = favs.length ? favs.map(l=>loginRow(l,true)).join('') : '<div class="empty"><i data-lucide="star"></i><p>No favorites yet — tap the star on any login.</p></div>';
  $('#favNotes').innerHTML = vault.notes.slice(0,3).map(n=>`<div class="list-row"><div class="ico ico-lav"><i data-lucide="sticky-note"></i></div><div class="row-main"><b>${esc(n.title)}</b><span>${esc(n.content.slice(0,60))}</span></div></div>`).join('');
  refreshIcons();
}
function renderSettings(){
  $('#setName').value = vault.profile.name || '';
  $('#setEmail').value = vault.profile.email || '';
  $('#setAutoLock').value = String(vault.settings.autoLockMinutes ?? 5);
  $('#setClipboard').checked = !!vault.settings.clipboardClear;
  $('#setWeak').checked = !!vault.settings.weakWarnings;
  $('#setBreach').checked = !!vault.settings.breachAlerts;
}

/* ---------- login CRUD ---------- */
function openLoginModal(id){
  editingLoginId = id || null;
  const l = id ? vault.logins.find(x=>x.id===id) : null;
  $('#loginModalTitle').textContent = l ? 'Edit login' : 'Add login';
  $('#fSite').value = l?.site || ''; $('#fUrl').value = l?.url || '';
  $('#fUser').value = l?.username || ''; $('#fPass').value = l?.password || '';
  $('#fCat').value = l?.category || 'Work'; $('#fNotes').value = l?.notes || '';
  $('#fFav').checked = !!l?.favorite;
  $('#loginModal').classList.add('open'); refreshIcons();
}
function closeModal(id){ $('#'+id).classList.remove('open'); }
async function saveLogin(e){
  e.preventDefault();
  const data = { site:$('#fSite').value.trim(), url:$('#fUrl').value.trim(), username:$('#fUser').value.trim(), password:$('#fPass').value, category:$('#fCat').value, notes:$('#fNotes').value.trim(), favorite:$('#fFav').checked };
  if(!data.site || !data.username || !data.password){ toast('Site, username and password are required'); return; }
  if(editingLoginId){
    const l = vault.logins.find(x=>x.id===editingLoginId);
    Object.assign(l, data, {updatedAt:new Date().toISOString()});
    toast('Login updated');
  } else {
    vault.logins.push({ id:uid(), ...data, createdAt:new Date().toISOString(), updatedAt:new Date().toISOString() });
    toast('Login saved to your vault');
  }
  await saveVault(); closeModal('loginModal'); renderPage(currentPage); renderDashboard();
}
async function deleteLogin(){
  if(!editingLoginId) return;
  if(!confirm('Delete this login? This cannot be undone.')) return;
  vault.logins = vault.logins.filter(x=>x.id!==editingLoginId);
  await saveVault(); closeModal('loginModal'); renderPage(currentPage); toast('Login deleted');
}
function togglePwVisibility(inputId, btn){
  const inp = $('#'+inputId);
  inp.type = inp.type === 'password' ? 'text' : 'password';
  btn.innerHTML = '<i data-lucide="' + (inp.type==='password'?'eye':'eye-off') + '"></i>'; refreshIcons();
}
async function copyLoginPassword(id){
  const l = vault.logins.find(x=>x.id===id); if(l) await copyText(l.password, 'Password copied');
}
async function toggleFavorite(id){
  const l = vault.logins.find(x=>x.id===id); if(!l) return;
  l.favorite = !l.favorite; await saveVault(); renderPage(currentPage); toast(l.favorite ? 'Added to favorites' : 'Removed from favorites');
}
function useGeneratedPassword(){
  if(!genPassword) generatePassword();
  openLoginModal(null); $('#fPass').value = genPassword; $('#fPass').type='text';
}

/* ---------- notes & cards CRUD ---------- */
function openNoteModal(id){
  editingNoteId = id || null;
  const n = id ? vault.notes.find(x=>x.id===id) : null;
  $('#noteModalTitle').textContent = n ? 'Edit note' : 'Add secure note';
  $('#nTitle').value = n?.title || ''; $('#nContent').value = n?.content || '';
  $('#noteModal').classList.add('open');
}
async function saveNote(e){
  e.preventDefault();
  if(editingNoteId){ const n=vault.notes.find(x=>x.id===editingNoteId); n.title=$('#nTitle').value.trim(); n.content=$('#nContent').value; }
  else vault.notes.unshift({id:uid(), title:$('#nTitle').value.trim()||'Untitled note', content:$('#nContent').value, color:'#ede9ff', createdAt:new Date().toISOString()});
  await saveVault(); closeModal('noteModal'); renderNotes(); toast('Note saved');
}
async function deleteNote(id){ if(!confirm('Delete this note?')) return; vault.notes=vault.notes.filter(x=>x.id!==id); await saveVault(); renderNotes(); toast('Note deleted'); }
function openCardModal(id){
  editingCardId = id || null;
  const c = id ? vault.cards.find(x=>x.id===id) : null;
  $('#cardModalTitle').textContent = c ? 'Edit card' : 'Add credit card';
  $('#cName').value=c?.name||''; $('#cHolder').value=c?.holder||''; $('#cNumber').value=c?.number||''; $('#cExpiry').value=c?.expiry||''; $('#cCvv').value=c?.cvv||'';
  $('#cardModal').classList.add('open');
}
async function saveCard(e){
  e.preventDefault();
  const data={name:$('#cName').value.trim()||'Card', holder:$('#cHolder').value.trim(), number:$('#cNumber').value.replace(/\s/g,''), expiry:$('#cExpiry').value.trim(), cvv:$('#cCvv').value.trim(), brand:$('#cNumber').value.trim().startsWith('5')?'Mastercard':'Visa'};
  if(editingCardId){ Object.assign(vault.cards.find(x=>x.id===editingCardId), data); }
  else vault.cards.push({id:uid(), ...data, color: vault.cards.length%2 ? 'cc-2':'cc-1'});
  await saveVault(); closeModal('cardModal'); renderCards(); toast('Card saved');
}
async function deleteCard(id){ if(!confirm('Delete this card?')) return; vault.cards=vault.cards.filter(x=>x.id!==id); await saveVault(); renderCards(); toast('Card deleted'); }
async function saveIdentity(e){
  e.preventDefault();
  vault.identity={firstName:$('#idFirst').value.trim(), lastName:$('#idLast').value.trim(), email:$('#idEmail').value.trim(), phone:$('#idPhone').value.trim(), address:$('#idAddress').value.trim(), dob:$('#idDob').value};
  await saveVault(); toast('Identity saved');
}
async function saveSettings(e){
  e.preventDefault();
  vault.profile.name=$('#setName').value.trim()||'Yanto';
  vault.profile.email=$('#setEmail').value.trim();
  vault.settings.autoLockMinutes=parseInt($('#setAutoLock').value,10);
  vault.settings.clipboardClear=$('#setClipboard').checked;
  vault.settings.weakWarnings=$('#setWeak').checked;
  vault.settings.breachAlerts=$('#setBreach').checked;
  await saveVault(); startAutoLock(); renderDashboard(); toast('Settings saved');
}
async function changeMasterPassword(){
  const cur=$('#curPw').value, next=$('#newPw').value, conf=$('#confPw').value;
  if(!cur||!next||next!==conf){ toast('Check your current and new passwords'); return; }
  if(next.length<8){ toast('New master password must be at least 8 characters'); return; }
  if(!(await unlockCheck(cur))){ toast('Current master password is incorrect'); return; }
  const salt=bufToB64(crypto.getRandomValues(new Uint8Array(16)));
  masterKey=await deriveKey(next, salt);
  const verifier=await encryptWithKey(masterKey,'KEYORA-VERIFIER');
  await saveVault(salt, verifier);
  $('#curPw').value=$('#newPw').value=$('#confPw').value='';
  toast('Master password changed — vault re-encrypted');
}
async function unlockCheck(pw){
  const stored=loadStored(); if(!stored) return false;
  try{ const k=await deriveKey(pw, stored.salt); return (await decryptWithKey(k, stored.verifier.iv, stored.verifier.data))==='KEYORA-VERIFIER'; }catch{ return false; }
}
function exportBackup(){
  const blob=new Blob([localStorage.getItem(LS_KEY)||''],{type:'application/json'});
  const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='keyora-encrypted-backup.json'; a.click();
  toast('Encrypted backup downloaded');
}
async function resetVault(){
  if(!confirm('Erase the entire vault? This deletes all logins, notes and cards.')) return;
  localStorage.removeItem(LS_KEY); localStorage.removeItem(LS_GEN);
  lock();
}

/* ---------- lock screen ---------- */
function refreshLockScreen(){
  const has = !!loadStored();
  $('#lockTitle').textContent = has ? 'Welcome back' : 'Create your vault';
  $('#lockSub').textContent = has ? 'Enter your master password to unlock KEYORA.' : 'Choose a master password. It encrypts everything — KEYORA never sees it.';
  $('#setupFields').style.display = has ? 'none' : 'block';
  $('#confirmPassword').style.display = has ? 'none' : 'block';
  const cl = $('#confirmLabel'); if(cl) cl.style.display = has ? 'none' : 'block';
  $('#unlockBtn').textContent = has ? 'Unlock vault' : 'Create vault & load demo data';
  $('#profileName').value = '';
}
async function handleLockSubmit(e){
  e.preventDefault();
  const has = !!loadStored();
  const err = $('#unlockError');
  if(has){
    const pw=$('#unlockPassword').value;
    if(!pw){ err.textContent='Enter your master password.'; err.classList.add('show'); return; }
    const ok=await unlockVault(pw);
    if(!ok){ err.textContent='Wrong master password. Try again.'; err.classList.add('show'); return; }
    toast('Vault unlocked');
  } else {
    const pw=$('#unlockPassword').value, conf=$('#confirmPassword').value, name=$('#profileName').value.trim()||'Yanto';
    if(pw.length<8){ err.textContent='Master password must be at least 8 characters.'; err.classList.add('show'); return; }
    if(pw!==conf){ err.textContent='Passwords do not match.'; err.classList.add('show'); return; }
    await setupVault(pw, name);
    toast('Vault created — demo data loaded');
  }
}
function showApp(){
  $('#lockScreen').classList.remove('open');
  $('#app').style.display='flex';
  $('#userName').textContent = vault.profile.name || 'Yanto';
  $('#userEmail').textContent = vault.profile.email || '';
  $('#avatarInit').textContent = (vault.profile.name||'Y').charAt(0).toUpperCase();
  $$('.nav-item .badge').forEach(b=>{ if(b.dataset.count==='vault') b.textContent = vault.logins.length; });
  showPage('dashboard');
}

/* ---------- init ---------- */
document.addEventListener('DOMContentLoaded', ()=>{
  refreshLockScreen();
  $('#lockScreen').classList.add('open');
  $('#lockForm').addEventListener('submit', handleLockSubmit);
  $('#loginForm').addEventListener('submit', saveLogin);
  $('#noteForm').addEventListener('submit', saveNote);
  $('#cardForm').addEventListener('submit', saveCard);
  $('#identityForm').addEventListener('submit', saveIdentity);
  $('#settingsForm').addEventListener('submit', saveSettings);
  $$('.nav-item').forEach(b=>b.addEventListener('click', ()=>showPage(b.dataset.page)));
  $('#menuBtn').addEventListener('click', ()=>$('#sidebar').classList.toggle('open'));
  $('#lockBtn').addEventListener('click', lock);
  $('#genLength').addEventListener('input', generatePassword);
  ['genLower','genUpper','genNumbers','genSymbols'].forEach(id=>$('#'+id).addEventListener('change', generatePassword));
  generatePassword();
  refreshIcons();
});
