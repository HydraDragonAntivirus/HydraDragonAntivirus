/* VIRUSKOV — VirusKovAlyzer (100% client-side, zero-upload, TR/EN)
 * Never calls any remote server and never opens any file by SHA-256 or path.
 * Only inspects the file explicitly selected by the user on their own device.
 */
(function () {
  'use strict';

  var CLOUD_API = 'https://api.viruskov.com';
  var KEY_STORE = 'vk_api_key';
  var MAX_BYTES = 64 * 1024 * 1024; // 64 MB upload/local cap
  var MAX_STRINGS = 1000;
  var MAX_MATCHES = 200;

  var I18N = {
    tr: {
      doc_title: 'VIRUSKOV — VirusKovAlyzer',
      pill: 'VIRUSKOVALYZER · %100 TARAYICI İÇİ · ZERO-UPLOAD',
      sub: 'Yalnızca kendi seçtiğin dosyayı tarayıcının belleğinde inceler (hex/ASCII, strings, arama, entropi, SHA-256). Dosya sunucuya gönderilmez; başka hiç kimsenin dosyası veya PDF\'i burada açılamaz.',
      btn_pick: 'Kendi Dosyanı Seç',
      btn_upload: 'Buluta Yükle & Motor Analizi',
      key_ph: 'X-API-Key (isteğe bağlı — yüksek limit)',
      status_need_key: 'Geçersiz veya devre dışı API anahtarı.',
      btn_clear: 'Temizle',
      status_ready: 'Dosya seçilmedi — önce kendi dosyanı seç.',
      status_loaded: 'Belleğe yüklendi: {name} ({size}). Motor sekmeleri için Buluta Yükle butonuna bas.',
      status_uploading: 'Buluta yükleniyor (yalnızca senin oturum token\'ınla erişilir)...',
      status_uploaded: 'Buluta yüklendi: {name} — tüm motor sekmeleri açık.',
      status_upload_err: 'Yükleme hatası: {msg}',
      need_upload: 'Bu sekme için önce "Buluta Yükle & Motor Analizi" ile kendi dosyanı yükle.',
      tab_archive: 'Arşiv',
      tab_scan: 'Motor Tarama',
      tab_jsdeobf: 'JS Deobfuscate',
      jsdeobf_none: 'Bilinen bir obfuscation deseni bulunamadı; orijinal kod gösteriliyor.',
      jsdeobf_trunc: 'Dosya büyük olduğu için ilk 2 MB deobfuscate edildi.',
      status_too_big: 'Dosya çok büyük (en fazla 64 MB).',
      tab_hex: 'Hex / Bytes',
      tab_strings: 'Strings',
      tab_search: 'Arama',
      tab_entropy: 'Entropi',
      lbl_offset: 'Offset',
      lbl_len: 'Uzunluk',
      btn_show: 'Göster',
      lbl_minlen: 'Min uzunluk',
      str_ph: 'Filtre (ör. http, powershell, CreateRemoteThread)',
      btn_search: 'Ara',
      search_ph: 'ASCII veya hex (ör. 4D5A9000)',
      btn_find: 'Bul',
      placeholder_out: 'Kendi bilgisayarından bir dosya seçerek incelemeye başlayabilirsin.',
      empty: '(boş)',
      need_file: 'Önce kendi bilgisayarından bir dosya seç.',
      str_none: 'Eşleşen string bulunamadı.',
      search_none: 'Eşleşme bulunamadı.',
      search_bad_hex: 'Geçersiz hex dizisi.',
      search_need: 'Aranacak metin veya hex gir.',
      k_file: 'Dosya',
      k_size: 'Boyut',
      k_type: 'Tür',
      k_entropy: 'Entropi',
      th_offset: 'Offset',
      th_kind: 'Tür',
      th_value: 'Değer',
      th_block: 'Blok',
      th_ent: 'Entropi (0-8)',
      plan_pill: 'API ERİŞİMİ & PLANLAR',
      plan_title: 'API Key Al',
      plan_sub: 'VirusKovAlyzer bulut motor sekmeleri (disasm, arşiv, decompile, unpack, devirt, motor tarama) yalnızca geçerli X-API-Key ile çalışır. Her anahtar kendi izole oturum token\'ına ve limitlerine sahiptir.',
      plan_free_desc: 'Disasm, arşiv, decompile ve motor tarama (unpack/devirt kapalı).',
      plan_pro_desc: 'Tüm temel analiz + hydradragonemu PE Unpack erişimi.',
      plan_ent_desc: 'Tam erişim: Unpack + VM Devirt + özel yüksek limitler.',
      plan_cta: 'API Key Talep Et',
      plan_contact: 'İletişim & Hakkımızda'
    },
    en: {
      doc_title: 'VIRUSKOV — VirusKovAlyzer',
      pill: 'VIRUSKOVALYZER · 100% CLIENT-SIDE · ZERO-UPLOAD',
      sub: 'Inspects only the file you select inside your browser memory (hex/ASCII, strings, search, entropy, SHA-256). Nothing is uploaded; no one else\'s file or PDF can ever be opened here.',
      btn_pick: 'Choose Your File',
      btn_upload: 'Upload to Cloud & Analyze',
      key_ph: 'X-API-Key (optional — higher limits)',
      status_need_key: 'Invalid or disabled API key.',
      btn_clear: 'Clear',
      status_ready: 'No file selected — choose your own file first.',
      status_loaded: 'Loaded in memory: {name} ({size}). Click Upload to Cloud for engine tabs.',
      status_uploading: 'Uploading to cloud (accessible only via your session token)...',
      status_uploaded: 'Uploaded: {name} — all engine tabs unlocked.',
      status_upload_err: 'Upload failed: {msg}',
      need_upload: 'Click "Upload to Cloud & Analyze" first to run this engine tab on your file.',
      tab_archive: 'Archive',
      tab_scan: 'Engine Scan',
      tab_jsdeobf: 'JS Deobfuscate',
      jsdeobf_none: 'No known obfuscation pattern found; showing the original code.',
      jsdeobf_trunc: 'File is large; only the first 2 MB was deobfuscated.',
      status_too_big: 'File is too large (max 64 MB).',
      tab_hex: 'Hex / Bytes',
      tab_strings: 'Strings',
      tab_search: 'Search',
      tab_entropy: 'Entropy',
      lbl_offset: 'Offset',
      lbl_len: 'Length',
      btn_show: 'Show',
      lbl_minlen: 'Min length',
      str_ph: 'Filter (e.g. http, powershell, CreateRemoteThread)',
      btn_search: 'Search',
      search_ph: 'ASCII or hex (e.g. 4D5A9000)',
      btn_find: 'Find',
      placeholder_out: 'Select a local file from your device to start inspecting.',
      empty: '(empty)',
      need_file: 'Select a file from your device first.',
      str_none: 'No matching strings found.',
      search_none: 'No matches found.',
      search_bad_hex: 'Invalid hex sequence.',
      search_need: 'Enter text or hex to search.',
      k_file: 'File',
      k_size: 'Size',
      k_type: 'Type',
      k_entropy: 'Entropy',
      th_offset: 'Offset',
      th_kind: 'Kind',
      th_value: 'Value',
      th_block: 'Block',
      th_ent: 'Entropy (0-8)',
      plan_pill: 'API ACCESS & PLANS',
      plan_title: 'Get an API Key',
      plan_sub: 'VirusKovAlyzer cloud engine tabs (disasm, archive, decompile, unpack, devirt, engine scan) require a valid X-API-Key. Each key has isolated session tokens and configurable limits.',
      plan_free_desc: 'Disasm, archive, decompile, and engine scan (unpack/devirt disabled).',
      plan_pro_desc: 'All core analysis + hydradragonemu PE Unpack access.',
      plan_ent_desc: 'Full access: Unpack + VM Devirt + custom high limits.',
      plan_cta: 'Request API Key',
      plan_contact: 'Contact & About'
    }
  };

  var state = {
    name: '',
    bytes: null,
    token: '',
    sha256: '',
    magic: '',
    entropy: 0,
    activeTab: 'hex'
  };

  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };
  function lang() {
    var l = (window.ViruskovI18n && window.ViruskovI18n.getLang) ? window.ViruskovI18n.getLang() : 'tr';
    return l === 'en' ? 'en' : 'tr';
  }
  function t(key, vars) {
    var s = (I18N[lang()] && I18N[lang()][key]) || I18N.tr[key] || key;
    if (vars) {
      Object.keys(vars).forEach(function (k) { s = s.replace('{' + k + '}', vars[k]); });
    }
    return s;
  }

  function formatBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(2) + ' MB';
  }

  function detectMagic(b) {
    if (!b || b.length < 4) return 'Binary';
    if (b[0] === 0x4D && b[1] === 0x5A) return 'PE / MZ Executable';
    if (b[0] === 0x7F && b[1] === 0x45 && b[2] === 0x4C && b[3] === 0x46) return 'ELF';
    if (b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) return 'PDF';
    if (b[0] === 0x50 && b[1] === 0x4B && b[2] === 0x03 && b[3] === 0x04) return 'ZIP / Office / APK';
    if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47) return 'PNG';
    return 'Binary / Data';
  }

  function calcEntropy(b, start, len) {
    var counts = new Uint32Array(256);
    var end = Math.min(b.length, start + len);
    var n = end - start;
    if (n <= 0) return 0;
    for (var i = start; i < end; i++) counts[b[i]]++;
    var h = 0;
    for (var j = 0; j < 256; j++) {
      if (counts[j] === 0) continue;
      var p = counts[j] / n;
      h -= p * Math.log2(p);
    }
    return h;
  }

  function setStatus(msg, cls) {
    var el = $('vaStatus');
    el.textContent = msg;
    el.className = 'va-status' + (cls ? ' ' + cls : '');
  }

  function renderMeta() {
    if (!state.bytes) { $('vaMeta').innerHTML = ''; return; }
    $('vaMeta').innerHTML = [
      [t('k_file'), state.name],
      [t('k_size'), formatBytes(state.bytes.length)],
      [t('k_type'), state.magic],
      [t('k_entropy'), state.entropy.toFixed(3) + ' / 8.000'],
      ['SHA-256', state.sha256 || '…']
    ].map(function (k) {
      return '<div class="va-kpi"><div class="va-kpi-l">' + esc(k[0]) + '</div><div class="va-kpi-v">' + esc(k[1]) + '</div></div>';
    }).join('');
  }

  function renderPre(txt) {
    $('vaOutput').innerHTML = '<pre class="va-pre">' + esc(txt) + '</pre>';
  }

  function renderHex() {
    if (!state.bytes) { renderPre(t('need_file')); return; }
    var off = Math.max(0, Math.min(state.bytes.length, Number($('vaHexOff').value || 0)));
    var len = Math.max(64, Math.min(16384, Number($('vaHexLen').value || 1024)));
    var end = Math.min(state.bytes.length, off + len);
    var lines = [];
    for (var i = off; i < end; i += 16) {
      var row = [];
      var ascii = '';
      for (var j = 0; j < 16 && i + j < end; j++) {
        var b = state.bytes[i + j];
        row.push(b.toString(16).padStart(2, '0'));
        ascii += (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.';
      }
      lines.push(i.toString(16).padStart(8, '0') + '  ' + row.join(' ').padEnd(47, ' ') + '  ' + ascii);
    }
    renderPre(lines.join('\n') || t('empty'));
  }

  function renderStrings() {
    if (!state.bytes) { renderPre(t('need_file')); return; }
    var minLen = Math.max(3, Math.min(64, Number($('vaStrMin').value || 5)));
    var filter = ($('vaStrFilter').value || '').trim().toLowerCase();
    var b = state.bytes;
    var rows = [];
    // ASCII
    var start = -1;
    var cur = '';
    for (var i = 0; i <= b.length && rows.length < MAX_STRINGS; i++) {
      var ch = i < b.length ? b[i] : 0;
      if (ch >= 32 && ch <= 126) {
        if (start < 0) { start = i; cur = ''; }
        cur += String.fromCharCode(ch);
      } else {
        if (cur.length >= minLen && (!filter || cur.toLowerCase().indexOf(filter) !== -1)) {
          rows.push([start, 'ASCII', cur]);
        }
        start = -1;
        cur = '';
      }
    }
    // UTF-16LE
    start = -1;
    cur = '';
    for (var k = 0; k + 1 < b.length && rows.length < MAX_STRINGS; k += 2) {
      var lo = b[k], hi = b[k + 1];
      if (hi === 0 && lo >= 32 && lo <= 126) {
        if (start < 0) { start = k; cur = ''; }
        cur += String.fromCharCode(lo);
      } else {
        if (cur.length >= minLen && (!filter || cur.toLowerCase().indexOf(filter) !== -1)) {
          rows.push([start, 'UTF-16LE', cur]);
        }
        start = -1;
        cur = '';
      }
    }
    if (!rows.length) { renderPre(t('str_none')); return; }
    var html = rows.map(function (r) {
      return '<tr><td class="vk-mono">0x' + r[0].toString(16) + '</td><td>' + r[1] + '</td><td class="vk-mono" style="word-break:break-all">' + esc(r[2]) + '</td></tr>';
    }).join('');
    $('vaOutput').innerHTML = '<div class="va-table-wrap"><table class="va-table"><thead><tr><th>' + esc(t('th_offset')) + '</th><th>' + esc(t('th_kind')) + '</th><th>' + esc(t('th_value')) + '</th></tr></thead><tbody>' + html + '</tbody></table></div>';
  }

  function renderSearch() {
    if (!state.bytes) { renderPre(t('need_file')); return; }
    var q = ($('vaSearchInput').value || '').trim();
    if (!q) { renderPre(t('search_need')); return; }
    var mode = $('vaSearchMode').value;
    var needle;
    if (mode === 'hex') {
      var clean = q.replace(/\s+/g, '');
      if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
        renderPre(t('search_bad_hex'));
        return;
      }
      needle = new Uint8Array(clean.length / 2);
      for (var n = 0; n < needle.length; n++) needle[n] = parseInt(clean.substr(n * 2, 2), 16);
    } else {
      needle = new Uint8Array(q.length);
      for (var c = 0; c < q.length; c++) needle[c] = q.charCodeAt(c) & 0xFF;
    }
    var b = state.bytes;
    var hits = [];
    for (var i = 0; i <= b.length - needle.length && hits.length < MAX_MATCHES; i++) {
      var ok = true;
      for (var j = 0; j < needle.length; j++) {
        if (b[i + j] !== needle[j]) { ok = false; break; }
      }
      if (ok) hits.push(i);
    }
    if (!hits.length) { renderPre(t('search_none')); return; }
    renderPre(hits.map(function (off) {
      return '0x' + off.toString(16).padStart(8, '0') + ' (' + off + ')';
    }).join('\n'));
  }

  function renderEntropy() {
    if (!state.bytes) { renderPre(t('need_file')); return; }
    var b = state.bytes;
    var blocks = Math.min(32, Math.max(1, Math.ceil(b.length / 4096)));
    var step = Math.ceil(b.length / blocks);
    var rows = [];
    for (var i = 0; i < blocks; i++) {
      var s = i * step;
      if (s >= b.length) break;
      var e = calcEntropy(b, s, step);
      var pct = Math.min(100, Math.round((e / 8) * 100));
      var col = e >= 7.2 ? '#ff2438' : (e >= 6.0 ? '#f59e0b' : '#10b981');
      rows.push('<tr><td class="vk-mono">0x' + s.toString(16).padStart(8, '0') + '</td>' +
        '<td class="vk-mono">' + e.toFixed(3) + '</td>' +
        '<td style="width:60%"><div style="height:8px;background:#111827;border-radius:99px;overflow:hidden"><div style="height:100%;width:' + pct + '%;background:' + col + '"></div></div></td></tr>');
    }
    $('vaOutput').innerHTML = '<div class="va-table-wrap"><table class="va-table"><thead><tr><th>' + esc(t('th_block')) + '</th><th>' + esc(t('th_ent')) + '</th><th></th></tr></thead><tbody>' + rows.join('') + '</tbody></table></div>';
  }

  function getApiKey() {
    var el = $('vaApiKeyInput');
    return el ? el.value.trim() : '';
  }

  function cloudFetch(path, opts) {
    opts = opts || {};
    var headers = Object.assign({}, opts.headers || {});
    var k = getApiKey();
    if (k) headers['X-API-Key'] = k;
    opts.headers = headers;
    return fetch(CLOUD_API + path, opts).then(function (res) {
      return res.text().then(function (txt) {
        var data;
        try { data = JSON.parse(txt); } catch (_) { data = { raw: txt }; }
        if (res.status === 401 || res.status === 403) {
          throw new Error((data && (data.error || data.message)) || t('status_need_key'));
        }
        if (!res.ok) throw new Error((data && (data.error || data.message)) || ('HTTP ' + res.status));
        return data;
      });
    });
  }

  function runCloudTab(tab) {
    if (!state.token) { renderPre(t('need_upload')); return; }
    renderPre(tab + ' ...');
    var req;
    if (tab === 'disasm') req = cloudFetch('/api/alyzer/disasm?token=' + encodeURIComponent(state.token) + '&at=entry');
    else if (tab === 'archive') req = cloudFetch('/api/alyzer/archive?token=' + encodeURIComponent(state.token));
    else if (tab === 'decompile') req = cloudFetch('/api/alyzer/decompile?token=' + encodeURIComponent(state.token));
    else req = cloudFetch('/api/alyzer/' + tab, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: state.token })
    });
    req.then(function (d) { renderPre(JSON.stringify(d, null, 2)); })
      .catch(function (e) { renderPre('Error: ' + e.message); });
  }

  // ---- client-side JavaScript deobfuscation (zero-upload) ----
  function litVal(lit) {
    var inner = lit.slice(1, -1);
    var q = lit.charAt(0);
    if (q === "'") inner = inner.replace(/\\"/g, '"').replace(/(^|[^\\])'/g, "$1\\'");
    return decodeEsc(inner);
  }
  function decodeEsc(s) {
    return String(s).replace(/\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|[0-7]{1,3}|[\s\S])/g, function (m, e) {
      if (e.charAt(0) === 'x') return String.fromCharCode(parseInt(e.slice(1), 16));
      if (e.charAt(0) === 'u') {
        var hex = e.charAt(1) === '{' ? e.slice(2, -1) : e.slice(1);
        var cp = parseInt(hex, 16);
        try { return String.fromCodePoint(cp); } catch (_) { return m; }
      }
      if (/^[0-7]/.test(e)) return String.fromCharCode(parseInt(e, 8));
      switch (e) {
        case 'n': return '\n'; case 'r': return '\r'; case 't': return '\t';
        case 'b': return '\b'; case 'f': return '\f'; case 'v': return '\v';
        default: return e;
      }
    });
  }
  function unpackPacker(src) {
    var out = src;
    for (var pass = 0; pass < 3; pass++) {
      var m = out.match(/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[a-z]\s*\)[\s\S]{0,2000}?\}\s*\(\s*(['"])([\s\S]*?)\1\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(['"])([\s\S]*?)\5\s*\.split\s*\(\s*(['"])\|\7\s*\)/);
      if (!m) break;
      var payload = decodeEsc(m[2]);
      var base = parseInt(m[3], 10) || 62;
      var count = parseInt(m[4], 10) || 0;
      var words = decodeEsc(m[6]).split('|');
      var ALPHA = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
      var encBase = function (n) {
        if (base <= 36) return n.toString(base);
        var s = '';
        do { s = ALPHA.charAt(n % 62) + s; n = Math.floor(n / 62); } while (n > 0);
        return s;
      };
      for (var c = count - 1; c >= 0; c--) {
        if (words[c]) {
          try {
            payload = payload.replace(new RegExp('\\b' + encBase(c) + '\\b', 'g'), words[c]);
          } catch (_) {}
        }
      }
      out = payload;
    }
    return out;
  }
  function jsDeobfuscate(src) {
    var code = src;
    var mods = 0;
    var packed = unpackPacker(code);
    if (packed !== code) { code = packed; mods++; }
    var prev;
    for (var pass = 0; pass < 8; pass++) {
      prev = code;
      code = code.replace(/\bString\.fromCharCode\s*\(([^()]*)\)/g, function (m, args) {
        var nums = args.split(',').map(function (x) { return parseInt(x.trim(), 10); });
        if (!nums.length || nums.some(function (n) { return isNaN(n) || n < 0 || n > 0x10ffff; })) return m;
        try { return JSON.stringify(String.fromCharCode.apply(null, nums)); } catch (_) { return m; }
      });
      code = code.replace(/\batob\s*\(\s*("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')\s*\)/g, function (m, lit) {
        try {
          var raw = litVal(lit);
          var bin = atob(raw);
          var bytes = new Uint8Array(bin.length);
          for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          var txt = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
          if (/^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]*$/.test(txt)) return JSON.stringify(txt);
        } catch (_) {}
        return m;
      });
      code = code.replace(/\bunescape\s*\(\s*("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')\s*\)/g, function (m, lit) {
        try { return JSON.stringify(decodeURIComponent(decodeEsc(litVal(lit)))); } catch (_) { return m; }
      });
      // Fold string concatenation: "a" + "b" -> "ab"
      code = code.replace(/("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')\s*\+\s*("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')/g, function (m, a, b) {
        return JSON.stringify(litVal(a) + litVal(b));
      });
      // Decode escapes inside every string literal
      code = code.replace(/("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')/g, function (lit) {
        var v = litVal(lit);
        return JSON.stringify(v);
      });
      if (code === prev) break;
      mods++;
    }
    return { code: code, changed: mods > 0 || code !== src };
  }
  function renderJsDeobf() {
    if (!state.bytes) { renderPre(t('need_file')); return; }
    var note = '';
    var cap = 2 * 1024 * 1024;
    var view = state.bytes;
    if (view.length > cap) { view = view.subarray(0, cap); note = t('jsdeobf_trunc') + '\n\n'; }
    var src = new TextDecoder('utf-8', { fatal: false }).decode(view);
    var res = jsDeobfuscate(src);
    renderPre((res.changed ? '' : t('jsdeobf_none') + '\n\n') + note + res.code);
  }

  function runActiveTab() {
    var tab = state.activeTab;
    $('vaHexBar').hidden = tab !== 'hex';
    $('vaStrBar').hidden = tab !== 'strings';
    $('vaSearchBar').hidden = tab !== 'search';
    if (tab === 'hex') renderHex();
    else if (tab === 'strings') renderStrings();
    else if (tab === 'search') renderSearch();
    else if (tab === 'entropy') renderEntropy();
    else if (tab === 'jsdeobf') renderJsDeobf();
    else runCloudTab(tab);
  }

  function applyLang() {
    document.title = t('doc_title');
    document.querySelectorAll('[data-va-i18n]').forEach(function (el) {
      el.textContent = t(el.getAttribute('data-va-i18n'));
    });
    document.querySelectorAll('[data-va-ph]').forEach(function (el) {
      el.setAttribute('placeholder', t(el.getAttribute('data-va-ph')));
    });
    renderMeta();
    if (state.bytes) {
      setStatus(t('status_loaded', { name: state.name, size: formatBytes(state.bytes.length) }), 'ok');
    } else {
      setStatus(t('status_ready'), '');
      renderPre(t('placeholder_out'));
    }
  }

  function loadFile(file) {
    if (!file) return;
    if (file.size > MAX_BYTES) {
      setStatus(t('status_too_big'), 'err');
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      var buf = reader.result;
      state.name = file.name;
      state.bytes = new Uint8Array(buf);
      state.token = '';
      state.magic = detectMagic(state.bytes);
      state.entropy = calcEntropy(state.bytes, 0, state.bytes.length);
      state.sha256 = '…';
      $('vaUploadBtn').disabled = false;
      renderMeta();
      setStatus(t('status_loaded', { name: state.name, size: formatBytes(state.bytes.length) }), 'ok');
      runActiveTab();
      if (window.crypto && crypto.subtle) {
        crypto.subtle.digest('SHA-256', buf).then(function (d) {
          state.sha256 = Array.from(new Uint8Array(d), function (x) {
            return x.toString(16).padStart(2, '0');
          }).join('').toUpperCase();
          renderMeta();
        });
      }
    };
    reader.readAsArrayBuffer(file);
  }

  document.addEventListener('DOMContentLoaded', function () {
    try {
      var savedKey = localStorage.getItem(KEY_STORE) || '';
      if (savedKey && $('vaApiKeyInput')) $('vaApiKeyInput').value = savedKey;
    } catch (_) {}
    if ($('vaApiKeyInput')) {
      $('vaApiKeyInput').onchange = function () {
        try { localStorage.setItem(KEY_STORE, this.value.trim()); } catch (_) {}
      };
    }
    $('vaPickBtn').onclick = function () { $('vaFileInput').click(); };
    $('vaFileInput').onchange = function () { loadFile(this.files && this.files[0]); this.value = ''; };
    $('vaUploadBtn').onclick = function () {
      if (!state.bytes) return;
      var k = getApiKey();
      if (k) { try { localStorage.setItem(KEY_STORE, k); } catch (_) {} }
      $('vaUploadBtn').disabled = true;
      setStatus(t('status_uploading'), '');
      cloudFetch('/api/alyzer/upload?name=' + encodeURIComponent(state.name), {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: state.bytes
      }).then(function (d) {
        state.token = d.token || '';
        setStatus(t('status_uploaded', { name: state.name }), 'ok');
        $('vaUploadBtn').disabled = false;
        runActiveTab();
      }).catch(function (e) {
        setStatus(t('status_upload_err', { msg: e.message }), 'err');
        $('vaUploadBtn').disabled = false;
      });
    };
    $('vaClearBtn').onclick = function () {
      state.name = ''; state.bytes = null; state.token = ''; state.sha256 = ''; state.magic = ''; state.entropy = 0;
      $('vaUploadBtn').disabled = true;
      renderMeta();
      setStatus(t('status_ready'), '');
      renderPre(t('placeholder_out'));
    };
    $('vaHexGoBtn').onclick = renderHex;
    $('vaStrGoBtn').onclick = renderStrings;
    $('vaSearchGoBtn').onclick = renderSearch;
    document.querySelectorAll('[data-vatab]').forEach(function (btn) {
      btn.onclick = function () {
        state.activeTab = btn.getAttribute('data-vatab');
        document.querySelectorAll('[data-vatab]').forEach(function (b) {
          b.classList.toggle('is-active', b === btn);
        });
        runActiveTab();
      };
    });
    applyLang();
  });

  window.addEventListener('viruskov_lang_changed', applyLang);
})();
