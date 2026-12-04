/* Residents' signature form. Checks here are for convenience only: the server re-checks everything. */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  var form = $('sign-form');
  if (!form) return;

  var PAPER = '#FFFFFF', PEN = '#1B2A4A';
  var cfg = { buildings: null, codeRequired: false };

  // ---- site settings from the server (which apartments exist, whether a residents' code is on) ----
  try {
    fetch('/api/config', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (c) {
        if (c && c.buildings) {
          cfg = c;
          $('q-code').hidden = !c.codeRequired;
        }
      })
      .catch(function () { /* the form still works; the server validates */ });
  } catch (e) { /* very old browser */ }

  // ---- validation helpers ----
  var NAME_RE = null;
  try { NAME_RE = new RegExp('^[\\p{L}\\p{M}][\\p{L}\\p{M} .\'’"׳״־\\-]*$', 'u'); } catch (e) { NAME_RE = null; }
  function validName(s, max) { return s.length >= 2 && s.length <= max && (!NAME_RE || NAME_RE.test(s)); }

  function validTZ(s) {
    if (!/^\d{8,9}$/.test(s)) return false;
    s = ('000000000' + s).slice(-9);
    if (/^(\d)\1{8}$/.test(s)) return false;
    var sum = 0;
    for (var i = 0; i < 9; i++) {
      var n = Number(s.charAt(i)) * ((i % 2) + 1);
      if (n > 9) n -= 9;
      sum += n;
    }
    return sum % 10 === 0;
  }
  function validPhone(d) { return /^0(5\d{8}|7\d{8}|[23489]\d{7})$/.test(d); }

  // ---- signature pad ----
  var pad = (function () {
    var c = $('sig'), ctx = c.getContext('2d'), strokes = [], cur = null;

    function paint() {
      var w = c.width, h = c.height, dpr = window.devicePixelRatio || 1;
      ctx.fillStyle = PAPER; ctx.fillRect(0, 0, w, h);
      ctx.strokeStyle = PEN; ctx.lineWidth = 2.4 * dpr; ctx.lineCap = 'round'; ctx.lineJoin = 'round';
      strokes.forEach(function (s) {
        if (!s.length) return;
        ctx.beginPath(); ctx.moveTo(s[0][0] * w, s[0][1] * h);
        if (s.length === 1) ctx.lineTo(s[0][0] * w + 0.1, s[0][1] * h + 0.1);
        for (var i = 1; i < s.length; i++) ctx.lineTo(s[i][0] * w, s[i][1] * h);
        ctx.stroke();
      });
    }
    function size() {
      var r = c.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
      if (!r.width) return;
      var w = Math.round(r.width * dpr), h = Math.round(r.height * dpr);
      if (c.width !== w || c.height !== h) { c.width = w; c.height = h; }
      paint();
    }
    function pt(e) {
      var r = c.getBoundingClientRect();
      return [Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)), Math.min(1, Math.max(0, (e.clientY - r.top) / r.height))];
    }
    c.addEventListener('pointerdown', function (e) {
      if (e.button > 0) return;
      e.preventDefault();
      try { c.setPointerCapture(e.pointerId); } catch (_) { /* not supported */ }
      cur = [pt(e)]; strokes.push(cur);
      $('sig-hint').hidden = true;
      $('sig-box').classList.remove('invalid'); $('err-sig').hidden = true;
      size();
    });
    c.addEventListener('pointermove', function (e) {
      if (!cur) return;
      e.preventDefault();
      cur.push(pt(e)); size();
    });
    function end() { cur = null; }
    c.addEventListener('pointerup', end);
    c.addEventListener('pointercancel', end);
    if (window.ResizeObserver) new ResizeObserver(size).observe(c); else window.addEventListener('resize', size);

    // Strokes as whole numbers 0..1000, thinned so the request stays small.
    function exportStrokes(step) {
      var out = [];
      strokes.forEach(function (s) {
        var flat = [], lx = -99, ly = -99;
        for (var i = 0; i < s.length; i++) {
          var x = Math.round(s[i][0] * 1000), y = Math.round(s[i][1] * 1000);
          if (i === 0 || i === s.length - 1 || Math.abs(x - lx) + Math.abs(y - ly) >= step) { flat.push(x, y); lx = x; ly = y; }
        }
        if (flat.length >= 2) out.push(flat);
      });
      return out;
    }
    function count(list) { var n = 0; list.forEach(function (s) { n += s.length / 2; }); return n; }
    function extent(list) {
      var minX = 1000, maxX = 0, minY = 1000, maxY = 0;
      list.forEach(function (s) {
        for (var i = 0; i < s.length; i += 2) {
          if (s[i] < minX) minX = s[i]; if (s[i] > maxX) maxX = s[i];
          if (s[i + 1] < minY) minY = s[i + 1]; if (s[i + 1] > maxY) maxY = s[i + 1];
        }
      });
      return (maxX - minX) + (maxY - minY);
    }

    return {
      size: size,
      clear: function () { strokes = []; cur = null; $('sig-hint').hidden = false; size(); },
      /** Returns the strokes ready to send, or a string naming the problem. */
      result: function () {
        var step = 3, list = exportStrokes(step);
        while (count(list) > 2000 && step < 60) { step *= 2; list = exportStrokes(step); }
        if (!list.length || count(list) < 8 || extent(list) < 60) return 'missing';
        if (list.length > 80 || count(list) > 2500) return 'complex';
        return list;
      }
    };
  })();
  $('sig-clear').addEventListener('click', function () { pad.clear(); });

  // ---- form state ----
  function val(id) { return $(id).value.replace(/\s+/g, ' ').trim(); }
  function radio(name) { var el = form.querySelector('input[name="' + name + '"]:checked'); return el ? el.value : ''; }
  var GROUPS = { building: 1, role: 1, ownerAns: 1, tenantAns: 1 };
  var firstBad = null;

  function setErr(id, msg) {
    var p = $('err-' + id); p.textContent = msg; p.hidden = false;
    var target;
    if (GROUPS[id]) { $('grp-' + id).classList.add('invalid'); target = $('grp-' + id).querySelector('input'); }
    else if (id === 'sig') { $('sig-box').classList.add('invalid'); target = $('sig-box'); }
    else { target = $(id); target.setAttribute('aria-invalid', 'true'); target.setAttribute('aria-describedby', 'err-' + id); }
    if (!firstBad) firstBad = target;
  }
  function clearErrs() {
    firstBad = null;
    Array.prototype.forEach.call(form.querySelectorAll('.err'), function (p) { p.hidden = true; p.textContent = ''; });
    Array.prototype.forEach.call(form.querySelectorAll('[aria-invalid]'), function (el) { el.removeAttribute('aria-invalid'); el.removeAttribute('aria-describedby'); });
    Array.prototype.forEach.call(form.querySelectorAll('.invalid'), function (el) { el.classList.remove('invalid'); });
    $('form-alert').hidden = true;
  }
  function showAlert(text) { var a = $('form-alert'); a.textContent = text; a.hidden = false; }
  function focusFirstBad() {
    if (!firstBad) { $('form-alert').scrollIntoView({ block: 'center', behavior: 'smooth' }); return; }
    try { firstBad.focus({ preventScroll: true }); } catch (_) { /* not focusable */ }
    (firstBad.closest('.field') || firstBad).scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
  function countAlert() {
    var n = form.querySelectorAll('.err:not([hidden])').length;
    showAlert(n === 1 ? 'נשאר פרט אחד לתיקון. הוא מסומן באדום.' : 'נשארו ' + n + ' פרטים לתיקון. הם מסומנים באדום.');
  }

  function updateBranch() {
    var role = radio('role'), oa = radio('ownerAns'), ta = radio('tenantAns');
    $('q-owner').hidden = role !== 'owner';
    $('q-tenant').hidden = role !== 'tenant';
    $('q-ownername').hidden = !(role === 'tenant' && ta !== '');
    $('ownername-opt').hidden = ta !== 'no';
    var showReason = (role === 'owner' && oa === 'no') || (role === 'tenant' && ta === 'no');
    $('q-reason').hidden = !showReason;
    $('reason-label').textContent = role === 'owner' ? 'מה הסיבה להתנגדות?' : 'מה הסיבה? (לא חובה)';
  }
  form.addEventListener('change', function (e) {
    var t = e.target;
    if (t.name && GROUPS[t.name]) { $('grp-' + t.name).classList.remove('invalid'); $('err-' + t.name).hidden = true; }
    if (t.id === 'consent') $('err-consent').hidden = true;
    updateBranch();
  });
  form.addEventListener('input', function (e) {
    var t = e.target;
    if (t.getAttribute && t.getAttribute('aria-invalid')) {
      t.removeAttribute('aria-invalid');
      var p = $('err-' + t.id); if (p) p.hidden = true;
    }
  });

  function roleWord(role) { return role === 'owner' ? 'בעל/ת דירה' : 'שוכר/ת'; }
  function answerLabel(role, answer) {
    if (role === 'owner') return answer === 'yes' ? 'מאשר/ת' : 'לא מאשר/ת';
    return answer === 'yes' ? 'מוכן/ה לשלם' : 'לא מוכן/ה לשלם';
  }

  // ---- collect and check ----
  function collect() {
    var ok = true;
    function bad(id, msg) { setErr(id, msg); ok = false; }

    var code = '';
    if (cfg.codeRequired) {
      code = val('code');
      if (!code) bad('code', 'הקלידו את קוד הדיירים שקיבלתם מוועד הבית.');
    }

    var building = radio('building');
    if (!building) bad('building', 'בחרו בניין.');
    var aptRaw = val('apt'), apt = Number(aptRaw);
    if (!/^\d{1,3}$/.test(aptRaw) || apt < 1) bad('apt', 'הקלידו מספר דירה בספרות, למשל 12.');
    else if (building && cfg.buildings && cfg.buildings[building] && apt > cfg.buildings[building]) {
      bad('apt', 'בבניין ' + building + ' יש דירות 1 עד ' + cfg.buildings[building] + '. בדקו את המספר.');
    }

    var first = val('first'), last = val('last');
    if (!validName(first, 40)) bad('first', 'הקלידו שם פרטי, באותיות בלבד.');
    if (!validName(last, 40)) bad('last', 'הקלידו שם משפחה, באותיות בלבד.');
    var phone = val('phone').replace(/\D/g, '');
    if (!validPhone(phone)) bad('phone', 'מספר הטלפון לא תקין. דוגמה: 050-1234567.');
    var tz = val('tz').replace(/\D/g, '');
    if (!validTZ(tz)) bad('tz', 'מספר תעודת הזהות לא תקין. בדקו את 9 הספרות, כולל ספרת הביקורת.');

    var role = radio('role'), answer = '', reason = '', ownerName = '';
    if (!role) bad('role', 'בחרו אם אתם בעלי הדירה או שוכרים.');
    if (role === 'owner') {
      answer = radio('ownerAns');
      if (!answer) bad('ownerAns', 'בחרו אם אתם מאשרים את הקמת השער.');
      else if (answer === 'no') {
        reason = val('reason');
        if (reason.length < 3) bad('reason', 'כתבו בקצרה את סיבת ההתנגדות.');
      }
    }
    if (role === 'tenant') {
      answer = radio('tenantAns');
      if (!answer) bad('tenantAns', 'בחרו אם אתם מוכנים להשתתף בתשלום.');
      else {
        ownerName = val('ownerName');
        if (answer === 'yes' && !validName(ownerName, 80)) bad('ownerName', 'הקלידו את שם בעל/ת הדירה, באותיות בלבד.');
        if (answer === 'no' && ownerName && !validName(ownerName, 80)) bad('ownerName', 'שם בעל/ת הדירה לא תקין. הקלידו אותיות בלבד, או השאירו ריק.');
        if (answer === 'no') reason = val('reason');
      }
    }

    var strokes = pad.result();
    if (strokes === 'missing') bad('sig', 'חסרה חתימה. חתמו באצבע בתוך המסגרת.');
    else if (strokes === 'complex') bad('sig', 'החתימה ארוכה מדי. נקו אותה וחתמו שוב.');
    if (!$('consent').checked) bad('consent', 'סמנו את תיבת האישור כדי לשלוח.');

    if (!ok) return null;
    return {
      building: Number(building), apt: apt, first: first, last: last, phone: phone, tz: tz,
      role: role, answer: answer, reason: reason, ownerName: ownerName,
      strokes: strokes, consent: true, code: code, website: $('website').value
    };
  }

  // ---- server replies ----
  function showServerErrors(errors, payload, dupRole) {
    var role = payload.role, n = 0;
    function put(id, msg) { setErr(id, msg); n++; }
    Object.keys(errors || {}).forEach(function (k) {
      var e = errors[k];
      if (k === 'building') put('building', 'בחרו בניין.');
      else if (k === 'apt') {
        if (e === 'duplicate') put('apt', 'כבר התקבלה חתימת ' + roleWord(dupRole || role) + ' עבור דירה ' + payload.apt + ' בבניין ' + payload.building + '. אם זו טעות, פנו לוועד הבית.');
        else if (e === 'range') put('apt', 'אין דירה כזו בבניין שנבחר. בדקו את המספר.');
        else put('apt', 'הקלידו מספר דירה בספרות, למשל 12.');
      }
      else if (k === 'first') put('first', 'הקלידו שם פרטי, באותיות בלבד.');
      else if (k === 'last') put('last', 'הקלידו שם משפחה, באותיות בלבד.');
      else if (k === 'phone') put('phone', 'מספר הטלפון לא תקין. דוגמה: 050-1234567.');
      else if (k === 'tz') put('tz', 'מספר תעודת הזהות לא תקין. בדקו את 9 הספרות, כולל ספרת הביקורת.');
      else if (k === 'role') put('role', 'בחרו אם אתם בעלי הדירה או שוכרים.');
      else if (k === 'answer') put(role === 'tenant' ? 'tenantAns' : 'ownerAns', 'בחרו אחת מהתשובות.');
      else if (k === 'reason') put('reason', e === 'required' ? 'כתבו בקצרה את סיבת ההתנגדות.' : 'הסיבה ארוכה מדי. קצרו אותה ל-500 תווים לכל היותר.');
      else if (k === 'ownerName') put('ownerName', 'הקלידו את שם בעל/ת הדירה, באותיות בלבד.');
      else if (k === 'sig') put('sig', 'חסרה חתימה. חתמו באצבע בתוך המסגרת.');
      else if (k === 'consent') put('consent', 'סמנו את תיבת האישור כדי לשלוח.');
      else if (k === 'code') put('code', 'קוד הדיירים שגוי. בדקו מול ההודעה מוועד הבית.');
    });
    if (n) countAlert(); else showAlert('השליחה נכשלה. בדקו את הפרטים ונסו שוב.');
    focusFirstBad();
  }

  function send(payload) {
    var ctrl = window.AbortController ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctrl) ctrl.abort(); }, 20000);
    return fetch('/api/sign', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'gate' },
      body: JSON.stringify(payload), signal: ctrl ? ctrl.signal : undefined
    }).then(function (r) {
      clearTimeout(timer);
      return r.json().catch(function () { return {}; }).then(function (j) { return { status: r.status, body: j || {} }; });
    }, function (e) { clearTimeout(timer); throw e; });
  }

  var sending = false;
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    if (sending) return;
    clearErrs();
    var payload = collect();
    if (!payload) { countAlert(); focusFirstBad(); return; }

    var btn = $('submit-btn'), label = btn.textContent;
    sending = true; btn.disabled = true; btn.textContent = 'שולח…';
    function release() { sending = false; btn.disabled = false; btn.textContent = label; }

    send(payload).then(function (res) {
      release();
      if (res.status === 200 && res.body.ok) {
        $('done-who').textContent = payload.first + ' ' + payload.last + ' · בניין ' + payload.building + ', דירה ' + payload.apt + ' · ' + (payload.role === 'owner' ? 'בעל/ת הדירה' : 'שוכר/ת');
        var pill = $('done-pill');
        pill.className = 'pill ' + (payload.answer === 'yes' ? 'ok' : 'no');
        pill.textContent = answerLabel(payload.role, payload.answer);
        form.reset(); pad.clear(); updateBranch(); // nothing personal is left in the page
        form.hidden = true;
        $('done').hidden = false;
        try { $('done').focus({ preventScroll: true }); } catch (_) { /* ignore */ }
        $('done').scrollIntoView({ block: 'center', behavior: 'smooth' });
      } else if (res.status === 400 || res.status === 409) {
        showServerErrors(res.body.errors, payload, res.body.role);
      } else if (res.status === 429) {
        var mins = Math.max(1, Math.ceil((res.body.retryAfter || 60) / 60));
        showAlert('נשלחו יותר מדי בקשות מהחיבור הזה. נסו שוב בעוד ' + (mins === 1 ? 'דקה' : mins + ' דקות') + '.');
        focusFirstBad();
      } else if (res.status === 413) {
        setErr('sig', 'החתימה ארוכה מדי. נקו אותה וחתמו שוב.'); countAlert(); focusFirstBad();
      } else if (res.status === 503) {
        showAlert('האתר עדיין בהקמה. נסו שוב מאוחר יותר.'); focusFirstBad();
      } else {
        showAlert('השליחה נכשלה בגלל תקלה באתר. הפרטים שמילאתם נשארו בטופס, נסו לשלוח שוב בעוד רגע.'); focusFirstBad();
      }
    }, function () {
      release();
      showAlert('השליחה נכשלה. בדקו את החיבור לאינטרנט ונסו שוב. הפרטים שמילאתם נשארו בטופס.');
      focusFirstBad();
    });
  });

  $('again-btn').addEventListener('click', function () {
    form.reset(); clearErrs(); updateBranch();
    $('done').hidden = true; form.hidden = false;
    pad.clear();
    form.scrollIntoView({ block: 'start', behavior: 'smooth' });
  });

  updateBranch();
  pad.size();
})();
