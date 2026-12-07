/* VIRUSKOV — Zero-Trust ECDSA P-256 Management Console */
(function () {
  'use strict';

  var API_BASE = 'https://api.viruskov.com';
  var state = {
    privKey: null,   // CryptoKey (in memory ONLY; never sent to server)
    pubStr: '',      // VKPUB-...
    workspace: null,
    selectedMachine: '',
    telemetry: null,
    activeTab: 'quarantine',
    pollTimer: null
  };

  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };

  function b64uEncode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64uDecode(str) {
    var pad = str.replace(/-/g, '+').replace(/_/g, '/');
    while (pad.length % 4) pad += '=';
    var bin = atob(pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomHex(nBytes) {
    var b = new Uint8Array(nBytes);
    crypto.getRandomValues(b);
    return Array.from(b, function (x) { return x.toString(16).padStart(2, '0'); }).join('');
  }

  async function generateKeyPair() {
    if (!window.crypto || !crypto.subtle) {
      throw new Error('Bu tarayıcı Web Crypto (HTTPS) desteklemiyor.');
    }
    var kp = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    var rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    var jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
    var x = b64uDecode(jwk.x);
    var y = b64uDecode(jwk.y);
    var d = b64uDecode(jwk.d);
    if (x.length !== 32 || y.length !== 32 || d.length !== 32) {
      throw new Error('Unexpected P-256 JWK coordinate size');
    }
    var privBytes = new Uint8Array(96);
    privBytes.set(x, 0);
    privBytes.set(y, 32);
    privBytes.set(d, 64);

    return {
      privKey: kp.privateKey,
      pubStr: 'VKPUB-' + b64uEncode(rawPub),
      privStr: 'VKPRIV-' + b64uEncode(privBytes)
    };
  }

  async function importPrivateKey(rawInput) {
    var clean = rawInput.trim();
    if (clean.startsWith('{')) {
      try {
        var parsed = JSON.parse(clean);
        if (parsed && parsed.private_key) clean = String(parsed.private_key).trim();
      } catch (_) {}
    }
    if (!clean.startsWith('VKPRIV-')) {
      throw new Error('Private Key VKPRIV- ile başlamalıdır (Public Key VKPUB- ile giriş yapılamaz).');
    }
    var bytes = b64uDecode(clean.slice('VKPRIV-'.length));
    if (bytes.length !== 96) {
      throw new Error('Geçersiz Private Key uzunluğu.');
    }
    var x = bytes.slice(0, 32);
    var y = bytes.slice(32, 64);
    var d = bytes.slice(64, 96);
    var jwk = {
      kty: 'EC',
      crv: 'P-256',
      x: b64uEncode(x),
      y: b64uEncode(y),
      d: b64uEncode(d),
      ext: true
    };
    var privKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign']
    );
    var rawPub = new Uint8Array(65);
    rawPub[0] = 0x04;
    rawPub.set(x, 1);
    rawPub.set(y, 33);
    return { privKey: privKey, pubStr: 'VKPUB-' + b64uEncode(rawPub) };
  }

  async function signText(privKey, text) {
    var data = new TextEncoder().encode(text);
    var sig = new Uint8Array(await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privKey,
      data
    ));
    return b64uEncode(sig);
  }

  async function signedFetch(method, path, bodyObj) {
    if (!state.privKey || !state.pubStr) throw new Error('Oturum kilitli.');
    var ts = Math.floor(Date.now() / 1000);
    var nonce = randomHex(12);
    var canonical = 'VK-AUTH-V1\n' + method.toUpperCase() + '\n' + path + '\n' + ts + '\n' + nonce;
    var sig = await signText(state.privKey, canonical);
    var headers = {
      'X-Console-Pub': state.pubStr,
      'X-Console-Ts': String(ts),
      'X-Console-Nonce': nonce,
      'X-Console-Sig': sig
    };
    var opts = { method: method, headers: headers, cache: 'no-store' };
    if (bodyObj !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(bodyObj);
    }
    var res = await fetch(API_BASE + path, opts);
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || ('HTTP ' + res.status));
    }
    return data;
  }

  async function sendSignedCommand(action, paramsObj) {
    var mid = state.selectedMachine;
    if (!mid) return;
    $('vcCmdStatus').textContent = 'İmzalı komut gönderiliyor: ' + action + '…';
    try {
      var commandId = 'cmd_' + randomHex(8);
      var issuedAt = Math.floor(Date.now() / 1000);
      var nonce = randomHex(12);
      var paramsJson = JSON.stringify(paramsObj || {});
      var canonical = 'VK-CMD-V1\n' + commandId + '\n' + mid + '\n' + action + '\n' + paramsJson + '\n' + issuedAt + '\n' + nonce;
      var signature = await signText(state.privKey, canonical);
      var path = '/api/v1/edr/console/devices/' + encodeURIComponent(mid) + '/command';
      await signedFetch('POST', path, {
        command_id: commandId,
        action: action,
        params_json: paramsJson,
        issued_at: issuedAt,
        nonce: nonce,
        signature: signature
      });
      $('vcCmdStatus').innerHTML = '<span class="vc-tag vc-tag-green">İmza doğrulandı</span> Komut kuyruğa alındı: <code>' + esc(action) + '</code> (OpenEDR 8 saniye içinde çalıştırır)';
      await refreshAll();
    } catch (e) {
      $('vcCmdStatus').innerHTML = '<span class="vc-tag vc-tag-red">Hata</span> ' + esc(e.message);
    }
  }

  function showOnceWarningModal(privStr, pubStr, wsId) {
    $('vcModalPriv').textContent = privStr;
    $('vcModalPub').textContent = pubStr;
    $('vcCopyPrivMsg').textContent = '';
    $('vcModalAck').checked = false;
    $('vcModalCloseBtn').disabled = true;
    $('vcKeyModal').hidden = false;

    $('vcDownloadKeyBtn').onclick = function () {
      var payload = JSON.stringify({
        format: 'viruskov-console-key-v1',
        workspace_id: wsId,
        public_key: pubStr,
        private_key: privStr,
        created_at: new Date().toISOString(),
        warning: 'KEEP PRIVATE KEY SECRET. NEVER ENTER VKPRIV ON ENDPOINT PCs.'
      }, null, 2);
      var blob = new Blob([payload], { type: 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = 'viruskov-' + wsId + '.vkkey';
      a.click();
      setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
      $('vcCopyPrivMsg').textContent = '.vkkey indirildi!';
    };
  }

  function formatTime(sec) {
    if (!sec) return '—';
    return new Date(sec * 1000).toLocaleString();
  }

  function formatBytes(n) {
    if (n == null) return '—';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(2) + ' MB';
  }

  function renderWorkspace() {
    var ws = state.workspace;
    if (!ws) return;
    $('vcWsId').textContent = ws.workspace_id || '—';
    $('vcWsPubShort').textContent = state.pubStr.slice(0, 18) + '…' + state.pubStr.slice(-8);
    $('vcInlinePub').textContent = state.pubStr;

    var devs = ws.devices || [];
    if (!devs.length) {
      $('vcDevicesStrip').innerHTML = '';
      $('vcNoDevices').hidden = false;
      $('vcDeviceDetail').hidden = true;
      return;
    }
    $('vcNoDevices').hidden = true;
    $('vcDeviceDetail').hidden = false;

    if (!devs.some(function (d) { return d.machine_id === state.selectedMachine; })) {
      state.selectedMachine = devs[0].machine_id;
    }

    $('vcDevicesStrip').innerHTML = devs.map(function (d) {
      var active = d.machine_id === state.selectedMachine ? ' is-active' : '';
      return '<button type="button" class="vc-dev-pill' + active + '" data-mid="' + esc(d.machine_id) + '">' +
        '<span class="vc-dot ' + (d.online ? 'on' : '') + '"></span>' +
        '<div><div style="font-weight:600">' + esc(d.hostname || d.machine_id) + '</div>' +
        '<div class="vk-mono vc-muted" style="font-size:0.72rem">' + (d.online ? 'Çevrimiçi' : 'Çevrimdışı') + ' · ' + esc(d.memory_mb) + ' MB · ' + (d.protection_paused ? 'Duraklatıldı' : 'Korumalı') + '</div></div>' +
        '</button>';
    }).join('');

    var sel = devs.find(function (d) { return d.machine_id === state.selectedMachine; });
    if (!sel) return;

    $('vcDevName').textContent = sel.hostname || sel.machine_id;
    $('vcDevMeta').textContent = 'Machine GUID: ' + sel.machine_id + ' · OS: ' + (sel.os_version || 'Windows') + ' · Son görülme: ' + formatTime(sel.last_seen);
    $('vcPauseBtn').hidden = !!sel.protection_paused;
    $('vcResumeBtn').hidden = !sel.protection_paused;

    var tel = state.telemetry || {};
    var threats = tel.threats || [];
    var behaviors = tel.behaviors || [];
    var quar = sel.quarantine_items || [];

    $('vcKpis').innerHTML = [
      ['Durum', sel.online ? '<span style="color:var(--accent-green)">Çevrimiçi</span>' : '<span style="color:var(--text-muted)">Çevrimdışı</span>'],
      ['Koruma', sel.protection_paused ? '<span style="color:var(--accent-amber)">Duraklatıldı</span>' : '<span style="color:var(--accent-green)">Aktif</span>'],
      ['edrsvc RAM', esc(sel.memory_mb) + ' MB'],
      ['Karantina', String(quar.length)],
      ['Tehditler', String(threats.length)],
      ['Davranışlar', String(behaviors.length)]
    ].map(function (k) {
      return '<div class="vc-kpi"><div class="vc-kpi-label">' + k[0] + '</div><div class="vc-kpi-val">' + k[1] + '</div></div>';
    }).join('');

    renderTabs(sel, tel);
  }

  function renderTabs(sel, tel) {
    var quar = sel.quarantine_items || [];
    var threats = (tel && tel.threats) || [];
    var behaviors = (tel && tel.behaviors) || [];
    var flows = (tel && tel.flows) || [];
    var events = (tel && tel.events) || [];
    var cmds = sel.commands || [];

    var qHtml = '<h3 style="margin-bottom:8px">Karantina Dosyaları (' + quar.length + ')</h3>' +
      '<div class="vc-table-wrap" style="margin-bottom:20px"><table class="vc-table"><thead><tr><th>Tespit</th><th>Orijinal Yol</th><th>Boyut</th><th>SHA-256</th><th>İşlem</th></tr></thead><tbody>' +
      (quar.length ? quar.map(function (q) {
        return '<tr><td><span class="vc-tag vc-tag-red">' + esc(q.detection) + '</span></td>' +
          '<td class="vk-mono" style="word-break:break-all">' + esc(q.original_path) + '</td>' +
          '<td class="vk-mono">' + esc(formatBytes(q.original_size)) + '</td>' +
          '<td class="vk-mono"><a href="../file/index.html?sha256=' + esc(q.sha256) + '">' + esc((q.sha256 || '').slice(0, 14)) + '…</a></td>' +
          '<td class="vc-row"><button type="button" class="vc-btn vc-btn-ok vc-btn-sm" data-qrestore="' + esc(q.file_name) + '">Geri Yükle</button><button type="button" class="vc-btn vc-btn-danger vc-btn-sm" data-qdelete="' + esc(q.file_name) + '">Sil</button></td></tr>';
      }).join('') : '<tr><td colspan="5" class="vc-muted">Karantinada dosya yok.</td></tr>') +
      '</tbody></table></div>' +
      '<h3 style="margin-bottom:8px">Son Tehdit Raporları (' + threats.length + ')</h3>' +
      '<div class="vc-table-wrap"><table class="vc-table"><thead><tr><th>Zaman</th><th>Tespit</th><th>Dosya / Yol</th><th>SHA-256</th></tr></thead><tbody>' +
      (threats.length ? threats.map(function (t) {
        return '<tr><td class="vk-mono">' + esc(formatTime(t.timestamp)) + '</td>' +
          '<td><span class="vc-tag vc-tag-red">' + esc(t.detection) + '</span></td>' +
          '<td class="vk-mono" style="word-break:break-all">' + esc(t.original_path || t.file_name) + '</td>' +
          '<td class="vk-mono"><a href="../file/index.html?sha256=' + esc(t.sha256) + '">' + esc((t.sha256 || '').slice(0, 16)) + '…</a></td></tr>';
      }).join('') : '<tr><td colspan="4" class="vc-muted">Bu cihaz için tehdit kaydı yok.</td></tr>') +
      '</tbody></table></div>';
    $('vcTabQuarantine').innerHTML = qHtml;

    $('vcTabBehaviors').innerHTML = '<div class="vc-table-wrap"><table class="vc-table"><thead><tr><th>Karar</th><th>Süreç / PID</th><th>Tespit / Kaynak</th><th>Komut Satırı / URL</th><th>İşlem</th></tr></thead><tbody>' +
      (behaviors.length ? behaviors.map(function (b) {
        var tagCls = b.verdict === 'malicious' ? 'vc-tag-red' : 'vc-tag-amber';
        return '<tr><td><span class="vc-tag ' + tagCls + '">' + esc(b.verdict) + '</span></td>' +
          '<td class="vk-mono">' + esc(b.process_name) + ' (' + esc(b.pid) + ')</td>' +
          '<td>' + esc(b.threat_name || b.detection) + '<div class="vc-muted vk-mono" style="font-size:0.72rem">' + esc(b.source) + '</div></td>' +
          '<td class="vk-mono" style="word-break:break-all;max-width:360px">' + esc(b.command_line || b.exe_path) + '</td>' +
          '<td>' + (b.pid > 4 ? '<button type="button" class="vc-btn vc-btn-danger vc-btn-sm" data-killpid="' + esc(b.pid) + '">PID Sonlandır</button>' : '') + '</td></tr>';
      }).join('') : '<tr><td colspan="5" class="vc-muted">Davranış uyarısı yok.</td></tr>') +
      '</tbody></table></div>';

    $('vcTabFlows').innerHTML = '<div class="vc-table-wrap"><table class="vc-table"><thead><tr><th>Süreç</th><th>Protokol</th><th>Hedef</th><th>Host / URL</th></tr></thead><tbody>' +
      (flows.length ? flows.map(function (f) {
        return '<tr><td class="vk-mono">' + esc(f.process_name) + ' (' + esc(f.pid) + ')</td>' +
          '<td class="vk-mono">' + esc(f.protocol) + '</td>' +
          '<td class="vk-mono">' + esc(f.dst_ip) + ':' + esc(f.dst_port) + '</td>' +
          '<td class="vk-mono" style="word-break:break-all">' + esc(f.url || f.hostname || f.dns_query || '—') + '</td></tr>';
      }).join('') : '<tr><td colspan="4" class="vc-muted">Ağ akışı yok.</td></tr>') +
      '</tbody></table></div>';

    $('vcTabEvents').innerHTML = '<div class="vc-table-wrap"><table class="vc-table"><thead><tr><th>Zaman</th><th>Olay</th><th>Süreç</th><th>Detay</th></tr></thead><tbody>' +
      (events.length ? events.map(function (e) {
        return '<tr><td class="vk-mono">' + esc(formatTime(e.timestamp)) + '</td>' +
          '<td><span class="vc-tag vc-tag-cyan">' + esc(e.event_type) + '</span></td>' +
          '<td class="vk-mono">' + esc(e.process_name) + ' (' + esc(e.pid) + ')</td>' +
          '<td class="vk-mono" style="word-break:break-all">' + esc(e.details || e.exe_path) + '</td></tr>';
      }).join('') : '<tr><td colspan="4" class="vc-muted">EDR olayı yok.</td></tr>') +
      '</tbody></table></div>';

    $('vcTabCommands').innerHTML = '<div class="vc-table-wrap"><table class="vc-table"><thead><tr><th>Komut</th><th>Parametre</th><th>Durum</th><th>Çıktı</th></tr></thead><tbody>' +
      (cmds.length ? cmds.map(function (c) {
        var cls = c.status === 'done' ? 'vc-tag-green' : c.status === 'failed' ? 'vc-tag-red' : 'vc-tag-amber';
        return '<tr><td class="vk-mono">' + esc(c.action) + '</td>' +
          '<td class="vk-mono">' + esc(c.params_json) + '</td>' +
          '<td><span class="vc-tag ' + cls + '">' + esc(c.status) + '</span></td>' +
          '<td class="vk-mono" style="word-break:break-all">' + esc(c.output || '—') + '</td></tr>';
      }).join('') : '<tr><td colspan="4" class="vc-muted">Henüz imzalı komut gönderilmedi.</td></tr>') +
      '</tbody></table></div>';
  }

  async function refreshAll() {
    if (!state.privKey) return;
    try {
      state.workspace = await signedFetch('GET', '/api/v1/edr/console/workspace');
      var devs = state.workspace.devices || [];
      if (devs.length) {
        if (!devs.some(function (d) { return d.machine_id === state.selectedMachine; })) {
          state.selectedMachine = devs[0].machine_id;
        }
        state.telemetry = await signedFetch(
          'GET',
          '/api/v1/edr/console/devices/' + encodeURIComponent(state.selectedMachine) + '/telemetry'
        );
      } else {
        state.telemetry = null;
      }
      renderWorkspace();
    } catch (e) {
      $('vcSyncInfo').textContent = 'Senkronizasyon hatası: ' + e.message;
    }
  }

  function enterConsoleView() {
    $('vcAuthView').hidden = true;
    $('vcConsoleView').hidden = false;
    $('vcSessionTopActions').hidden = false;
    clearInterval(state.pollTimer);
    state.pollTimer = setInterval(refreshAll, 5000);
    refreshAll();
  }

  function lockConsole() {
    clearInterval(state.pollTimer);
    state.privKey = null;
    state.pubStr = '';
    state.workspace = null;
    state.selectedMachine = '';
    state.telemetry = null;
    $('vcPrivInput').value = '';
    $('vcAuthView').hidden = false;
    $('vcConsoleView').hidden = true;
    $('vcSessionTopActions').hidden = true;
    $('vcUnlockMsg').textContent = '';
  }

  $('vcCreateBtn').onclick = async function () {
    $('vcCreateBtn').disabled = true;
    $('vcCreateMsg').textContent = 'ECDSA P-256 anahtar çifti üretiliyor…';
    try {
      var kp = await generateKeyPair();
      state.privKey = kp.privKey;
      state.pubStr = kp.pubStr;
      var ws = await signedFetch('POST', '/api/v1/edr/console/workspaces');
      $('vcCreateMsg').textContent = '';
      showOnceWarningModal(kp.privStr, kp.pubStr, ws.workspace_id);
      enterConsoleView();
    } catch (e) {
      state.privKey = null;
      state.pubStr = '';
      $('vcCreateMsg').textContent = 'Hata: ' + e.message;
    } finally {
      $('vcCreateBtn').disabled = false;
    }
  };

  $('vcUnlockBtn').onclick = async function () {
    var raw = $('vcPrivInput').value.trim();
    if (!raw) { $('vcUnlockMsg').textContent = 'Private Key (VKPRIV-...) girin.'; return; }
    $('vcUnlockBtn').disabled = true;
    $('vcUnlockMsg').textContent = '';
    try {
      var kp = await importPrivateKey(raw);
      state.privKey = kp.privKey;
      state.pubStr = kp.pubStr;
      state.workspace = await signedFetch('GET', '/api/v1/edr/console/workspace');
      $('vcPrivInput').value = '';
      enterConsoleView();
    } catch (e) {
      state.privKey = null;
      state.pubStr = '';
      $('vcUnlockMsg').textContent = e.message;
    } finally {
      $('vcUnlockBtn').disabled = false;
    }
  };

  $('vcFileInput').onchange = function (ev) {
    var f = ev.target.files && ev.target.files[0];
    if (!f) return;
    var reader = new FileReader();
    reader.onload = function () {
      $('vcPrivInput').value = String(reader.result || '');
      $('vcUnlockBtn').click();
    };
    reader.readAsText(f);
  };

  $('vcToggleEyeBtn').onclick = function () {
    var inp = $('vcPrivInput');
    inp.type = inp.type === 'password' ? 'text' : 'password';
    $('vcToggleEyeBtn').textContent = inp.type === 'password' ? 'Göster' : 'Gizle';
  };

  $('vcModalAck').onchange = function () {
    $('vcModalCloseBtn').disabled = !$('vcModalAck').checked;
  };
  $('vcModalCloseBtn').onclick = function () {
    if (!$('vcModalAck').checked) return;
    $('vcModalPriv').textContent = '';
    $('vcKeyModal').hidden = true;
  };
  $('vcCopyPrivBtn').onclick = function () {
    navigator.clipboard.writeText($('vcModalPriv').textContent);
    $('vcCopyPrivMsg').textContent = 'Kopyalandı!';
  };
  $('vcCopyPubBtn').onclick = function () {
    navigator.clipboard.writeText($('vcModalPub').textContent);
    $('vcCopyPubMsg').textContent = 'Public Key kopyalandı!';
  };

  $('vcShowPubBtn').onclick = function () {
    $('vcPubModalVal').textContent = state.pubStr;
    $('vcPubModal').hidden = false;
  };
  $('vcPubModalCopy').onclick = function () {
    navigator.clipboard.writeText($('vcPubModalVal').textContent);
    $('vcPubModalCopy').textContent = 'Kopyalandı!';
    setTimeout(function () { $('vcPubModalCopy').textContent = 'Kopyala'; }, 1200);
  };
  $('vcInlineCopyPub').onclick = function () {
    navigator.clipboard.writeText($('vcInlinePub').textContent);
    $('vcInlineCopyPub').textContent = 'Kopyalandı!';
    setTimeout(function () { $('vcInlineCopyPub').textContent = 'Public Key Kopyala'; }, 1200);
  };
  $('vcPubModalClose').onclick = function () { $('vcPubModal').hidden = true; };
  $('vcRefreshBtn').onclick = refreshAll;
  $('vcLockBtn').onclick = lockConsole;

  $('vcDevicesStrip').onclick = function (e) {
    var btn = e.target.closest('button[data-mid]');
    if (!btn) return;
    state.selectedMachine = btn.dataset.mid;
    refreshAll();
  };

  $('vcUnpairBtn').onclick = async function () {
    if (!state.selectedMachine || !confirm('Bu cihazı panelden kaldırmak istiyor musunuz?')) return;
    try {
      await signedFetch('DELETE', '/api/v1/edr/console/devices/' + encodeURIComponent(state.selectedMachine));
      state.selectedMachine = '';
      await refreshAll();
    } catch (e) {
      $('vcCmdStatus').textContent = 'Hata: ' + e.message;
    }
  };

  $('vcPauseBtn').onclick = function () { sendSignedCommand('pause_protection', {}); };
  $('vcResumeBtn').onclick = function () { sendSignedCommand('resume_protection', {}); };
  $('vcScanBtn').onclick = function () {
    var path = $('vcScanPath').value.trim();
    if (path) sendSignedCommand('scan_path', { path: path });
  };
  $('vcKillBtn').onclick = function () {
    var pid = Number($('vcKillPid').value);
    if (pid > 4) sendSignedCommand('kill_process', { pid: pid });
  };

  $('vcDeviceDetail').onclick = function (e) {
    var rs = e.target.closest('button[data-qrestore]');
    if (rs && confirm('Karantina dosyasını geri yüklemek istiyor musunuz?')) {
      sendSignedCommand('quarantine_restore', { file_name: rs.dataset.qrestore });
      return;
    }
    var dl = e.target.closest('button[data-qdelete]');
    if (dl && confirm('Karantina dosyasını kalıcı silmek istiyor musunuz?')) {
      sendSignedCommand('quarantine_delete', { file_name: dl.dataset.qdelete });
      return;
    }
    var kp = e.target.closest('button[data-killpid]');
    if (kp && confirm('PID ' + kp.dataset.killpid + ' sürecini sonlandırmak istiyor musunuz?')) {
      sendSignedCommand('kill_process', { pid: Number(kp.dataset.killpid) });
    }
  };

  document.querySelectorAll('[data-vctab]').forEach(function (btn) {
    btn.onclick = function () {
      state.activeTab = btn.dataset.vctab;
      document.querySelectorAll('[data-vctab]').forEach(function (b) {
        b.classList.toggle('is-active', b === btn);
      });
      $('vcTabQuarantine').hidden = state.activeTab !== 'quarantine';
      $('vcTabBehaviors').hidden = state.activeTab !== 'behaviors';
      $('vcTabFlows').hidden = state.activeTab !== 'flows';
      $('vcTabEvents').hidden = state.activeTab !== 'events';
      $('vcTabCommands').hidden = state.activeTab !== 'commands';
    };
  });
})();
