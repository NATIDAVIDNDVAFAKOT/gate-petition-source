/* Management page. All text from residents is inserted with textContent, never as HTML. */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  function h(tag, attrs) {
    var el = document.createElement(tag), k, v, i;
    if (attrs) for (k in attrs) {
      v = attrs[k];
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, v);
    }
    for (i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, kid) {
    if (kid == null || kid === false) return;
    if (Array.isArray(kid)) { kid.forEach(function (c) { add(el, c); }); return; }
    el.appendChild(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  function empty(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  var state;
  function resetState() {
    state = { user: null, role: 'viewer', items: [], total: 0, buildings: {}, open: {}, detail: {}, pendingDelete: null, busy: false,
      enrollSecret: '', users: [], pendingUser: null, tempPassword: '' };
  }
  resetState();

  // ---- server calls ----
  function api(method, path, body) {
    var opts = { method: method, credentials: 'same-origin', headers: { 'X-Requested-With': 'gate', Accept: 'application/json' } };
    if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    return fetch(path, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { return { status: r.status, body: j || {} }; });
    });
  }
  function describe(res) {
    if (res.status === 429) {
      var mins = Math.max(1, Math.ceil((res.body.retryAfter || 60) / 60));
      return 'יותר מדי בקשות. נסו שוב בעוד ' + (mins === 1 ? 'דקה' : mins + ' דקות') + '.';
    }
    if (res.status === 503) return 'האתר עדיין לא מוכן לעבודה: מסד הנתונים לא זמין. נסו שוב בעוד דקה.';
    return 'הפעולה נכשלה (שגיאה ' + res.status + '). נסו שוב.';
  }
  /** Handles the replies every call shares. Returns true when the caller should stop. */
  function failed(res) {
    if (res.status === 401) { showLogin('הכניסה פגה. היכנסו שוב.'); return true; }
    if (res.status !== 200 || !res.body.ok) { alertDash(describe(res)); return true; }
    return false;
  }
  function netFail() { alertDash('אין חיבור לשרת. בדקו את האינטרנט ונסו שוב.'); }
  function alertDash(text) { var a = $('dash-alert'); a.textContent = text; a.hidden = !text; }

  // ---- views ----
  function show(name) {
    $('boot').hidden = true;
    $('login').hidden = name !== 'login';
    $('must').hidden = name !== 'must';
    $('dash').hidden = name !== 'dash';
    $('sheet-view').hidden = name !== 'sheet';
  }
  function showLogin(note) {
    // Nothing personal stays in the page once the session is over.
    resetState();
    empty($('a-rows')); empty($('a-bld')); empty($('sheet'));
    var n = $('login-note'); n.textContent = note || ''; n.hidden = !note;
    $('err-login').hidden = true;
    $('password').value = ''; $('otp').value = '';
    showEnroll(null);
    clearAccountUi();
    show('login');
  }

  // ---- login / logout ----
  // First sign-in: the server answers a correct password with the secret for the authenticator
  // app. The panel below shows it, and the same form is then sent again with a code.
  function showEnroll(info) {
    var on = Boolean(info && info.secret);
    $('enroll').hidden = !on;
    $('otp-hint').hidden = on;
    $('enroll-secret').textContent = on ? info.secret.replace(/(.{4})/g, '$1 ').trim() : '';
    if (on) $('enroll-link').setAttribute('href', info.uri); else $('enroll-link').removeAttribute('href');
    $('enroll-copy').textContent = 'העתקת המפתח';
    state.enrollSecret = on ? info.secret : '';
  }
  $('enroll-copy').addEventListener('click', function () {
    var btn = $('enroll-copy');
    if (!state.enrollSecret || !navigator.clipboard) return;
    navigator.clipboard.writeText(state.enrollSecret).then(function () { btn.textContent = 'המפתח הועתק'; }, function () {});
  });

  $('login-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var err = $('err-login'), btn = $('login-btn');
    var enrolling = !$('enroll').hidden;
    var body = { username: $('username').value.trim(), password: $('password').value, code: $('otp').value.replace(/\s/g, '') };
    if (!body.username || !body.password) {
      err.textContent = 'מלאו שם משתמש וסיסמה.'; err.hidden = false; return;
    }
    if (enrolling ? !/^\d{6}$/.test(body.code) : (body.code !== '' && !/^\d{6}$/.test(body.code))) {
      err.textContent = 'הקוד מהאפליקציה הוא 6 ספרות.'; err.hidden = false; return;
    }
    err.hidden = true; btn.disabled = true;
    api('POST', '/api/admin/login', body).then(function (res) {
      btn.disabled = false;
      $('otp').value = '';
      if (res.status === 200 && res.body.ok) {
        $('password').value = ''; showEnroll(null); $('login-note').hidden = true;
        // A starting password only opens the "choose your own password" step.
        if (res.body.mustChange) showMust(res.body.user, body.password); else load();
        return;
      }
      if (res.body.enroll) {
        // The password stays in the form: it is sent again together with the first code.
        showEnroll(res.body.enroll);
        if (res.status === 401) { err.textContent = 'הקוד לא התקבל. הקלידו את הקוד שמוצג באפליקציה עכשיו.'; err.hidden = false; }
        $('otp').focus();
        return;
      }
      $('password').value = ''; showEnroll(null);
      if (res.status === 401) err.textContent = 'שם המשתמש, הסיסמה או הקוד שגויים. קוד מהאפליקציה תקף לחצי דקה ולשימוש אחד.';
      else if (res.status === 429) {
        var mins = Math.max(1, Math.ceil((res.body.retryAfter || 60) / 60));
        err.textContent = 'יותר מדי ניסיונות כניסה. נסו שוב בעוד ' + (mins === 1 ? 'דקה' : mins + ' דקות') + '.';
      }
      else err.textContent = describe(res);
      err.hidden = false;
    }, function () {
      btn.disabled = false;
      err.textContent = 'אין חיבור לשרת. בדקו את האינטרנט ונסו שוב.'; err.hidden = false;
    });
  });

  $('logout-btn').addEventListener('click', function () {
    api('POST', '/api/admin/logout', {}).then(function () { showLogin('יצאתם מהניהול.'); }, function () { showLogin(''); });
  });

  // ---- data ----
  // The list arrives in pages. Nothing is shown until every page is in.
  function load() {
    var all = [], seen = {}, first = null;
    function page(offset) {
      return api('GET', '/api/admin/responses' + (offset ? '?offset=' + offset : '')).then(function (res) {
        if (res.status === 401) { showLogin(state.user ? 'הכניסה פגה. היכנסו שוב.' : ''); return; }
        if (res.status === 403 && res.body.error === 'must_change') {
          return api('GET', '/api/admin/me').then(function (me) { showMust(me.body.user || '', ''); });
        }
        if (res.status !== 200 || !res.body.ok) {
          if (state.user) { alertDash(describe(res)); return; }
          show('login'); var e = $('err-login'); e.textContent = describe(res); e.hidden = false; return;
        }
        if (!first) first = res.body;
        (res.body.items || []).forEach(function (it) { if (!seen[it.id]) { seen[it.id] = true; all.push(it); } });
        if (typeof res.body.next === 'number' && res.body.next > offset && all.length < 5000) return page(res.body.next);
        state.user = first.user; state.role = first.role === 'admin' ? 'admin' : 'viewer';
        state.items = all; state.total = first.total || 0; state.buildings = first.buildings || {};
        alertDash('');
        show('dash');
        render();
        return loadUsers();
      });
    }
    return page(0).then(null, function () {
      if (state.user) netFail();
      else { show('login'); var e = $('err-login'); e.textContent = 'אין חיבור לשרת. בדקו את האינטרנט ונסו שוב.'; e.hidden = false; }
    });
  }

  // One vote per apartment. When both the owner and the tenant answered, the owner's answer counts.
  function stats() {
    var apts = {}, s = { yes: 0, ownerYes: 0, tenantOnlyYes: 0, no: 0, responded: 0, byB: {} };
    Object.keys(state.buildings).forEach(function (b) { s.byB[b] = { yes: 0, no: 0 }; });
    state.items.forEach(function (e) {
      var k = e.building + '-' + e.apt;
      if (!apts[k]) apts[k] = { building: e.building };
      apts[k][e.role] = e;
    });
    Object.keys(apts).forEach(function (k) {
      var a = apts[k], v;
      s.responded++;
      if (a.owner) v = a.owner.answer === 'yes' ? 'ownerYes' : 'no';
      else v = a.tenant.answer === 'yes' ? 'tenantOnlyYes' : 'no';
      if (!s.byB[a.building]) s.byB[a.building] = { yes: 0, no: 0 };
      if (v === 'no') { s.no++; s.byB[a.building].no++; }
      else { s.yes++; s[v]++; s.byB[a.building].yes++; }
    });
    s.pending = Math.max(0, state.total - s.responded);
    s.majority = Math.floor(state.total / 2) + 1;
    return s;
  }

  function answerLabel(e) {
    if (e.role === 'owner') return e.answer === 'yes' ? 'מאשר/ת' : 'לא מאשר/ת';
    return e.answer === 'yes' ? 'מוכן/ה לשלם' : 'לא מוכן/ה לשלם';
  }
  function fmtPhone(d) { d = String(d || ''); return d.length === 10 ? d.slice(0, 3) + '-' + d.slice(3) : (d.length === 9 ? d.slice(0, 2) + '-' + d.slice(2) : d); }
  function fmtTime(sec) {
    try { return new Intl.DateTimeFormat('he-IL', { day: 'numeric', month: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' }).format(new Date(sec * 1000)); }
    catch (e) { return new Date(sec * 1000).toLocaleString(); }
  }

  function filtered() {
    var b = $('f-building').value, role = $('f-role').value, ans = $('f-answer').value, q = $('f-q').value.trim();
    return state.items.filter(function (e) {
      if (b && String(e.building) !== b) return false;
      if (role && e.role !== role) return false;
      if (ans && e.answer !== ans) return false;
      if (q && (e.first + ' ' + e.last + ' ' + e.apt + ' ' + (e.ownerName || '')).indexOf(q) === -1) return false;
      return true;
    });
  }

  function drawSignature(canvas, strokes) {
    var g = canvas.getContext('2d'), w = canvas.width, hh = canvas.height;
    g.fillStyle = '#FFFFFF'; g.fillRect(0, 0, w, hh);
    g.strokeStyle = '#1B2A4A'; g.lineWidth = Math.max(2, w / 160); g.lineCap = 'round'; g.lineJoin = 'round';
    (strokes || []).forEach(function (s) {
      if (!s || s.length < 2) return;
      g.beginPath(); g.moveTo(s[0] / 1000 * w, s[1] / 1000 * hh);
      if (s.length === 2) g.lineTo(s[0] / 1000 * w + 0.1, s[1] / 1000 * hh + 0.1);
      for (var i = 2; i < s.length; i += 2) g.lineTo(s[i] / 1000 * w, s[i + 1] / 1000 * hh);
      g.stroke();
    });
  }

  function render() {
    var s = stats(), left = s.majority - s.yes;
    $('who').textContent = 'מחובר: ' + state.user + (state.role === 'admin' ? '' : ' (צופה)');
    $('pw-user').value = state.user;
    $('users-card').hidden = state.role !== 'admin';
    $('a-yes').textContent = s.yes;
    $('a-yes-s').textContent = 'מתוך ' + state.total + ' · רוב ב-' + s.majority;
    $('a-owner').textContent = s.ownerYes;
    $('a-owner-s').textContent = s.tenantOnlyYes + ' נוספות בחתימת שוכר בלבד';
    $('a-no').textContent = s.no;
    $('a-pending').textContent = s.pending;
    var st = $('a-status');
    st.className = 'pill ' + (left > 0 ? 'wait' : 'ok');
    st.textContent = left > 0 ? 'חסרות ' + left + ' דירות לרוב' : 'הושג רוב';

    var wrap = $('a-bld'); empty(wrap);
    Object.keys(state.buildings).forEach(function (b) {
      var apts = state.buildings[b] || 1, y = s.byB[b].yes, x = s.byB[b].no, rest = Math.max(0, apts - y - x);
      var yBar = h('i', { class: 'y' }), xBar = h('i', { class: 'x' });
      yBar.style.width = (y / apts * 100) + '%';
      xBar.style.width = (x / apts * 100) + '%';
      wrap.appendChild(h('div', { class: 'brow' },
        h('span', { class: 'mini-plate' }, b),
        h('div', { class: 'bbar', role: 'img', 'aria-label': 'בניין ' + b + ': ' + y + ' בעד, ' + x + ' נגד, ' + rest + ' טרם ענו' }, yBar, xBar),
        h('span', null, y + ' בעד · ' + x + ' נגד · ' + rest + ' טרם ענו')));
    });
    renderRows();
  }

  function detailRow(e) {
    var d = state.detail[e.id];
    var dl = h('dl', { class: 'det' },
      h('dt', null, 'טלפון'), h('dd', { class: 'ltr' }, fmtPhone(e.phone)),
      h('dt', null, 'ת"ז'), h('dd', { class: 'ltr' }, d ? d.tz : '•••••• ' + e.tzEnd),
      h('dt', null, 'מעמד'), h('dd', null, e.role === 'owner' ? 'בעל/ת הדירה' : 'שוכר/ת'),
      e.ownerName ? [h('dt', null, 'בעל/ת הדירה'), h('dd', null, e.ownerName)] : null,
      e.reason ? [h('dt', null, 'סיבה'), h('dd', null, e.reason)] : null,
      h('dt', null, 'נחתם'), h('dd', null, fmtTime(e.at)));
    if (d) {
      var canvas = h('canvas', { class: 'sig-view', width: '480', height: '160', role: 'img', 'aria-label': 'החתימה של ' + e.first + ' ' + e.last });
      drawSignature(canvas, d.strokes);
      add(dl, [h('dt', null, 'חתימה'), h('dd', null, canvas)]);
    }
    var actions = h('div', { class: 'det-actions' });
    if (!d) {
      actions.appendChild(h('button', { type: 'button', class: 'btn ghost small', onclick: function () { reveal(e.id); } }, 'הצגת ת"ז מלאה וחתימה'));
    }
    // Only an admin can delete a response. (The server enforces this too.)
    if (state.role === 'admin' && state.pendingDelete === e.id) {
      add(actions, [
        h('button', { type: 'button', class: 'btn danger small', onclick: function () { removeItem(e.id); } }, 'כן, למחוק את התשובה'),
        h('button', { type: 'button', class: 'btn ghost small', onclick: function () { state.pendingDelete = null; renderRows(); } }, 'ביטול')]);
    } else if (state.role === 'admin') {
      actions.appendChild(h('button', { type: 'button', class: 'btn ghost small', onclick: function () { state.pendingDelete = e.id; renderRows(); } }, 'מחיקת התשובה'));
    }
    return h('tr', { class: 'detail' }, h('td', { colspan: '5' }, dl, actions));
  }

  function renderRows() {
    var list = filtered(), tb = $('a-rows'); empty(tb);
    $('a-count').textContent = list.length === state.items.length
      ? state.items.length + ' תשובות'
      : 'מוצגות ' + list.length + ' מתוך ' + state.items.length + ' תשובות';
    if (!state.items.length) {
      tb.appendChild(h('tr', null, h('td', { colspan: '5', class: 'muted' }, 'עדיין לא התקבלו תשובות. שלחו לדיירים את כתובת האתר.')));
      return;
    }
    if (!list.length) {
      tb.appendChild(h('tr', null, h('td', { colspan: '5', class: 'muted' }, 'אין תשובות שמתאימות לסינון. נסו לשנות את הבחירה.')));
      return;
    }
    list.forEach(function (e) {
      var open = !!state.open[e.id], name = e.damaged ? '(לא ניתן לפענח)' : e.first + ' ' + e.last;
      tb.appendChild(h('tr', null,
        h('td', { class: 'c-apt', 'aria-label': 'בניין ' + e.building + ', דירה ' + e.apt }, h('span', { class: 'mini-plate' }, e.building), String(e.apt)),
        h('td', null, name),
        h('td', { class: 'hide-sm' }, e.role === 'owner' ? 'בעלים' : 'שוכר'),
        h('td', null, h('span', { class: 'pill ' + (e.answer === 'yes' ? 'ok' : 'no') }, answerLabel(e))),
        h('td', { class: 'c-x' }, h('button', {
          type: 'button', class: 'btn ghost small', 'aria-expanded': String(open),
          'aria-label': (open ? 'סגירת הפרטים של ' : 'הצגת הפרטים של ') + name,
          onclick: function () {
            state.open[e.id] = !open;
            if (open) { if (state.pendingDelete === e.id) state.pendingDelete = null; delete state.detail[e.id]; }
            renderRows();
          }
        }, open ? 'סגירה' : 'פרטים'))));
      if (open) tb.appendChild(detailRow(e));
    });
  }
  ['f-building', 'f-role', 'f-answer'].forEach(function (id) { $(id).addEventListener('change', renderRows); });
  $('f-q').addEventListener('input', renderRows);
  $('refresh-btn').addEventListener('click', function () { load(); });

  function fetchDetails(ids, purpose) {
    // In chunks, one after the other. Each call is written to the audit log on the server.
    var out = {}, i = 0;
    function next() {
      if (i >= ids.length) return Promise.resolve(out);
      var chunk = ids.slice(i, i + 10); i += 10;
      return api('POST', '/api/admin/details', { ids: chunk, purpose: purpose }).then(function (res) {
        if (failed(res)) return null;
        (res.body.items || []).forEach(function (d) { out[d.id] = d; });
        return next();
      });
    }
    return next();
  }

  function reveal(id) {
    fetchDetails([id], 'view').then(function (map) {
      if (!map) return;
      if (map[id]) state.detail[id] = map[id]; else alertDash('התשובה כבר לא קיימת. לחצו על רענון.');
      renderRows();
    }, netFail);
  }

  function removeItem(id) {
    api('DELETE', '/api/admin/responses/' + encodeURIComponent(id)).then(function (res) {
      state.pendingDelete = null;
      if (res.status === 404) { alertDash('התשובה כבר נמחקה.'); return load(); }
      if (failed(res)) return;
      state.items = state.items.filter(function (x) { return x.id !== id; });
      delete state.open[id]; delete state.detail[id];
      alertDash('');
      render();
    }, netFail);
  }

  // ---- export to a spreadsheet ----
  function csvCell(v) {
    v = String(v == null ? '' : v);
    // A cell that starts like a formula would be run by Excel. Neutralise it.
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
    return '"' + v.replace(/"/g, '""') + '"';
  }
  function toast(text, bad) { var t = $('toast'); t.textContent = text || ''; t.className = 'toast' + (bad ? ' bad' : ''); }

  $('csv-btn').addEventListener('click', function () {
    if (state.busy) return;
    var list = filtered();
    if (!list.length) { toast('אין תשובות להורדה.', true); return; }
    state.busy = true; toast('מכין את הקובץ…');
    fetchDetails(list.map(function (e) { return e.id; }), 'export').then(function (map) {
      state.busy = false;
      if (!map) { toast(''); return; }
      var rows = [['בניין', 'דירה', 'מעמד', 'שם פרטי', 'שם משפחה', 'טלפון', 'ת"ז', 'תשובה', 'סיבה', 'בעל/ת הדירה', 'נחתם'].map(csvCell).join(',')];
      list.slice().sort(byApartment).forEach(function (e) {
        var tz = map[e.id] ? String(map[e.id].tz) : '';
        // ="..." keeps the leading zeros of an ID number when the file is opened in Excel.
        var tzCell = /^\d{9}$/.test(tz) ? '"=""' + tz + '"""' : csvCell(tz);
        rows.push([csvCell(e.building), csvCell(e.apt), csvCell(e.role === 'owner' ? 'בעלים' : 'שוכר'), csvCell(e.first), csvCell(e.last),
          csvCell(fmtPhone(e.phone)), tzCell, csvCell(answerLabel(e)), csvCell(e.reason), csvCell(e.ownerName), csvCell(fmtTime(e.at))].join(','));
      });
      var blob = new Blob(['\uFEFF' + rows.join('\r\n')], { type: 'text/csv;charset=utf-8' });
      var url = URL.createObjectURL(blob), a = document.createElement('a');
      a.href = url; a.download = 'gate-signatures-' + new Date().toISOString().slice(0, 10) + '.csv';
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
      toast('הקובץ ירד. הוא מכיל פרטים אישיים, שמרו אותו במקום מוגן.');
    }, function () { state.busy = false; toast(''); netFail(); });
  });

  function byApartment(a, b) {
    return a.building - b.building || a.apt - b.apt || (a.role === b.role ? 0 : (a.role === 'owner' ? -1 : 1));
  }

  // ---- printable signature sheet ----
  $('sheet-btn').addEventListener('click', function () {
    if (state.busy) return;
    // Signatures from apartments that count as "for". A tenant's agreement is left out when
    // the owner of the same apartment refused, because that apartment counts as "against".
    var apts = {}, skipped = 0;
    state.items.forEach(function (e) { var k = e.building + '-' + e.apt; (apts[k] = apts[k] || {})[e.role] = e; });
    var list = state.items.filter(function (e) {
      if (e.answer !== 'yes') return false;
      var a = apts[e.building + '-' + e.apt];
      if (e.role === 'tenant' && a.owner && a.owner.answer === 'no') { skipped++; return false; }
      return true;
    }).sort(byApartment);
    if (!list.length) { toast('עדיין אין חתימות בעד.', true); return; }
    state.busy = true; toast('מכין את דף החתימות…');
    fetchDetails(list.map(function (e) { return e.id; }), 'export').then(function (map) {
      state.busy = false; toast('');
      if (!map) return;
      var s = stats(), sheet = $('sheet'); empty(sheet);
      var today;
      try { today = new Intl.DateTimeFormat('he-IL', { day: 'numeric', month: 'numeric', year: 'numeric' }).format(new Date()); } catch (e) { today = new Date().toLocaleDateString(); }
      sheet.appendChild(h('h2', null, 'הסכמת דיירים להקמת שער מתרומם בכניסה לחניון'));
      sheet.appendChild(h('p', { class: 'sheet-meta' }, 'בניינים 1, 3 ו-5 · הופק בתאריך ' + today + ' · ' + list.length + ' חתימות מ-' + s.yes + ' דירות, מתוך ' + state.total + ' דירות'));
      sheet.appendChild(h('p', { class: 'sheet-meta' }, 'בעלי הדירות שברשימה אישרו את הקמת השער. השוכרים שברשימה הסכימו להשתתף בתשלום.'));
      if (skipped) sheet.appendChild(h('p', { class: 'sheet-meta' }, 'לא נכללו ' + skipped + ' שוכרים שהסכימו לשלם, כי בעלי הדירות שלהם לא אישרו את ההקמה.'));
      var tbody = h('tbody');
      list.forEach(function (e) {
        var d = map[e.id] || { tz: '', strokes: [] };
        var canvas = h('canvas', { width: '450', height: '150', role: 'img', 'aria-label': 'חתימה' });
        drawSignature(canvas, d.strokes);
        tbody.appendChild(h('tr', null,
          h('td', null, e.building), h('td', null, e.apt),
          h('td', null, e.first + ' ' + e.last, e.ownerName ? [h('br'), 'בעל/ת הדירה: ' + e.ownerName] : null),
          h('td', null, e.role === 'owner' ? 'בעלים' : 'שוכר'),
          h('td', { class: 'ltr' }, d.tz), h('td', { class: 'ltr' }, fmtPhone(e.phone)),
          h('td', null, answerLabel(e)), h('td', null, canvas)));
      });
      sheet.appendChild(h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['בניין', 'דירה', 'שם', 'מעמד', 'ת"ז', 'טלפון', 'תשובה', 'חתימה'].map(function (t) { return h('th', { scope: 'col' }, t); }))),
        tbody)));
      show('sheet');
      window.scrollTo(0, 0);
    }, function () { state.busy = false; toast(''); netFail(); });
  });
  $('sheet-print').addEventListener('click', function () { window.print(); });
  $('sheet-back').addEventListener('click', function () { empty($('sheet')); show('dash'); });

  // ---- first sign-in: choose your own password ----
  function showMust(user, current) {
    resetState();
    empty($('a-rows')); empty($('a-bld')); empty($('sheet'));
    clearAccountUi();
    $('must-user').value = user || '';
    $('must-current').value = current || '';
    $('must-new').value = ''; $('must-again').value = '';
    $('err-must').hidden = true;
    show('must');
    (current ? $('must-new') : $('must-current')).focus();
  }
  var WEAK_TEXT = 'חלשה מדי. צריך לפחות 8 תווים, לא רצף או חזרה כמו 12345678, לא סיסמה נפוצה ולא חלק משם המשתמש.';

  $('must-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var err = $('err-must'), btn = $('must-btn');
    var current = $('must-current').value, next = $('must-new').value, again = $('must-again').value;
    function fail(text) { err.textContent = text; err.hidden = false; }
    if (!current) return fail('הקלידו את הסיסמה הראשונית שקיבלתם.');
    if (next.length < 8) return fail('הסיסמה החדשה קצרה מדי: לפחות 8 תווים.');
    if (next !== again) return fail('שתי ההקלדות של הסיסמה החדשה לא זהות.');
    err.hidden = true; btn.disabled = true;
    api('POST', '/api/admin/password', { current: current, next: next }).then(function (res) {
      btn.disabled = false;
      if (res.status === 401) { showLogin('הכניסה פגה. היכנסו שוב.'); return; }
      if (res.status === 200 && res.body.ok) {
        $('must-current').value = ''; $('must-new').value = ''; $('must-again').value = '';
        $('boot').hidden = false; $('must').hidden = true;
        return load();
      }
      if (res.status === 403 && res.body.error === 'password') { $('must-current').value = ''; return fail('הסיסמה הראשונית שגויה.'); }
      if (res.body.error === 'weak') return fail('הסיסמה החדשה ' + WEAK_TEXT);
      if (res.body.error === 'same') return fail('בחרו סיסמה שונה מהסיסמה הראשונית.');
      if (res.status === 429) return fail(tooManyText(res));
      fail(describe(res));
    }, function () { btn.disabled = false; fail('אין חיבור לשרת. בדקו את האינטרנט ונסו שוב.'); });
  });
  $('must-logout').addEventListener('click', function () {
    api('POST', '/api/admin/logout', {}).then(function () { showLogin('יצאתם מהניהול.'); }, function () { showLogin(''); });
  });

  // ---- my password ----
  function tooManyText(res) {
    var mins = Math.max(1, Math.ceil((res.body.retryAfter || 60) / 60));
    return 'יותר מדי ניסיונות עם סיסמה שגויה. נסו שוב בעוד ' + (mins === 1 ? 'דקה' : mins + ' דקות') + '.';
  }
  function clearAccountUi() {
    ['pw-current', 'pw-new', 'pw-again', 'u-pass', 'u-name', 'u-initial', 'must-user', 'must-current', 'must-new', 'must-again'].forEach(function (id) { $(id).value = ''; });
    $('pw-user').value = '';
    $('err-pw').hidden = true; $('ok-pw').textContent = '';
    $('err-users').hidden = true; $('u-note').textContent = '';
    showTemp(null);
    empty($('u-rows'));
    $('users-card').hidden = true;
  }

  $('pw-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var err = $('err-pw'), okNote = $('ok-pw'), btn = $('pw-btn');
    var current = $('pw-current').value, next = $('pw-new').value, again = $('pw-again').value;
    function fail(text) { err.textContent = text; err.hidden = false; }
    okNote.textContent = '';
    if (!current) return fail('הקלידו את הסיסמה הנוכחית.');
    if (next.length < 8) return fail('הסיסמה החדשה קצרה מדי: לפחות 8 תווים.');
    if (next !== again) return fail('שתי ההקלדות של הסיסמה החדשה לא זהות.');
    err.hidden = true; btn.disabled = true;
    api('POST', '/api/admin/password', { current: current, next: next }).then(function (res) {
      btn.disabled = false;
      if (res.status === 401) { showLogin('הכניסה פגה. היכנסו שוב.'); return; }
      if (res.status === 200 && res.body.ok) {
        $('pw-current').value = ''; $('pw-new').value = ''; $('pw-again').value = '';
        okNote.textContent = 'הסיסמה הוחלפה. מהכניסה הבאה משתמשים בסיסמה החדשה.';
        return;
      }
      if (res.status === 403 && res.body.error === 'password') { $('pw-current').value = ''; return fail('הסיסמה הנוכחית שגויה.'); }
      if (res.body.error === 'weak') return fail('הסיסמה החדשה ' + WEAK_TEXT);
      if (res.body.error === 'same') return fail('הסיסמה החדשה זהה לנוכחית.');
      if (res.status === 429) return fail(tooManyText(res));
      fail(describe(res));
    }, function () { btn.disabled = false; fail('אין חיבור לשרת. בדקו את האינטרנט ונסו שוב.'); });
  });

  // ---- users (admins only) ----
  var ROLE_LABEL = { admin: 'מנהל', viewer: 'צופה' };
  var CONFIRM = {
    'remove': function (u) { return 'להסיר את ' + u + '?'; },
    'reset-password': function (u) { return 'ליצור סיסמה חדשה ל-' + u + '?'; },
    'reset-totp': function (u) { return 'לאפס את אפליקציית האימות של ' + u + '?'; }
  };
  function usersErr(text) { var e = $('err-users'); e.textContent = text || ''; e.hidden = !text; }
  function showTemp(info) {
    var on = Boolean(info && info.password);
    $('u-result').hidden = !on;
    $('u-result-text').textContent = on ? 'סיסמה ראשונית למשתמש ' + info.username + ':' : '';
    $('u-temp').textContent = on ? info.password : '';
    $('u-copy').textContent = 'העתקת הסיסמה';
    state.tempPassword = on ? info.password : '';
  }
  $('u-copy').addEventListener('click', function () {
    var btn = $('u-copy');
    if (!state.tempPassword || !navigator.clipboard) return;
    navigator.clipboard.writeText(state.tempPassword).then(function () { btn.textContent = 'הסיסמה הועתקה'; }, function () {});
  });

  function loadUsers() {
    if (state.role !== 'admin') return;
    return api('GET', '/api/admin/users').then(function (res) {
      if (res.status === 401) { showLogin('הכניסה פגה. היכנסו שוב.'); return; }
      if (res.status !== 200 || !res.body.ok) { usersErr(describe(res)); return; }
      state.users = res.body.users || [];
      renderUsers();
    }, function () { usersErr('רשימת המשתמשים לא נטענה. בדקו את האינטרנט ולחצו על רענון.'); });
  }

  function renderUsers() {
    var tb = $('u-rows'); empty(tb);
    state.users.forEach(function (u) {
      var cell = h('td', null), p = state.pendingUser;
      if (u.you) cell.appendChild(h('span', { class: 'muted' }, 'החשבון שלך'));
      else if (p && p.u === u.u) {
        cell.appendChild(h('div', { class: 'u-actions' },
          h('span', null, CONFIRM[p.action](u.u)),
          h('button', { type: 'button', class: 'btn danger small', onclick: function () { userAction(p.action, u.u); } }, 'כן'),
          h('button', { type: 'button', class: 'btn ghost small', onclick: function () { state.pendingUser = null; renderUsers(); } }, 'ביטול')));
      } else {
        cell.appendChild(h('div', { class: 'u-actions' }, [['reset-password', 'סיסמה חדשה'], ['reset-totp', 'איפוס אימות'], ['remove', 'הסרה']].map(function (a) {
          return h('button', { type: 'button', class: 'btn ghost small', 'aria-label': a[1] + ': ' + u.u,
            onclick: function () { state.pendingUser = { action: a[0], u: u.u }; usersErr(''); renderUsers(); } }, a[1]);
        })));
      }
      tb.appendChild(h('tr', null,
        h('td', { class: 'ltr' }, u.u),
        h('td', null, ROLE_LABEL[u.role] || u.role),
        h('td', { class: 'hide-sm' }, u.totp === 'on' ? 'מחוברת' : 'תחובר בכניסה הבאה'),
        cell));
    });
  }

  function userAction(action, username, role, initial) {
    var pass = $('u-pass').value;
    $('u-note').textContent = '';
    if (!pass) { usersErr('כדי לאשר את הפעולה, הקלידו את הסיסמה שלך בשדה "הסיסמה שלך".'); $('u-pass').focus(); return; }
    usersErr('');
    var body = { action: action, username: username, password: pass };
    if (role) body.role = role;
    if (initial) body.initial = initial;
    return api('POST', '/api/admin/users', body).then(function (res) {
      state.pendingUser = null;
      if (res.status === 401) { showLogin('הכניסה פגה. היכנסו שוב.'); return; }
      if (res.status === 200 && res.body.ok) {
        $('u-pass').value = ''; $('u-name').value = ''; $('u-initial').value = '';
        if (res.body.password) showTemp(res.body);
        else {
          showTemp(null);
          $('u-note').textContent = action === 'remove' ? 'המשתמש ' + username + ' הוסר.'
            : 'אפליקציית האימות של ' + username + ' אופסה. בכניסה הבאה מחברים אותה מחדש.';
        }
        return loadUsers();
      }
      renderUsers();
      if (res.status === 403 && res.body.error === 'password') { $('u-pass').value = ''; usersErr('הסיסמה שלך שגויה. הקלידו אותה שוב ונסו שנית.'); }
      else if (res.status === 403) usersErr('אין לך הרשאה לפעולה הזאת.');
      else if (res.status === 409) usersErr('שם המשתמש הזה כבר קיים.');
      else if (res.status === 404) { usersErr('המשתמש כבר לא קיים.'); return loadUsers(); }
      else if (res.body.error === 'username') usersErr('שם משתמש לא תקין. מותר: 3 עד 40 תווים, אותיות באנגלית, ספרות, נקודה ומקף.');
      else if (res.body.error === 'weak_initial') usersErr('הסיסמה הראשונית ' + WEAK_TEXT);
      else if (res.body.error === 'self') usersErr('את הפעולה הזאת אי אפשר לעשות על החשבון שלך.');
      else if (res.body.error === 'limit') usersErr('הגעתם למספר המשתמשים המרבי. הסירו משתמש כדי להוסיף אחר.');
      else if (res.status === 429) usersErr(tooManyText(res));
      else usersErr(describe(res));
    }, function () { state.pendingUser = null; renderUsers(); usersErr('אין חיבור לשרת. בדקו את האינטרנט ונסו שוב.'); });
  }

  $('user-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    // "Dana Levi" becomes the account dana.levi, the same way the sign-in form reads it.
    var name = $('u-name').value.trim().toLowerCase().replace(/\s+/g, '.');
    var initial = $('u-initial').value;
    if (!/^[a-z0-9._-]{3,40}$/.test(name)) { usersErr('שם משתמש לא תקין. מותר: 3 עד 40 תווים, אותיות באנגלית, ספרות, נקודה ומקף.'); $('u-name').focus(); return; }
    if (initial && initial.length < 8) { usersErr('הסיסמה הראשונית קצרה מדי: לפחות 8 תווים, או השאירו את השדה ריק.'); $('u-initial').focus(); return; }
    userAction('add', name, $('u-role').value === 'admin' ? 'admin' : 'viewer', initial);
  });

  // ---- start ----
  load();
})();
