(function () {
  'use strict';

  var state = { csrf: null };

  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function formatTime(value) {
    if (!value) return '—';
    var date = new Date(typeof value === 'number' ? value : String(value).replace('T', ' '));
    return isNaN(date.getTime()) ? String(value) : date.toLocaleString('zh-CN');
  }

  function notice(message, isError) {
    var box = document.getElementById(isError ? 'notice' : 'result');
    var other = document.getElementById(isError ? 'result' : 'notice');
    other.hidden = true;
    box.textContent = message;
    box.hidden = false;
  }

  async function api(path, options) {
    options = options || {};
    var headers = Object.assign({}, options.headers || {});
    if (options.body) headers['Content-Type'] = 'application/json';
    var method = (options.method || 'GET').toUpperCase();
    if (state.csrf && method !== 'GET') headers['X-CSRF-Token'] = state.csrf;
    var response = await fetch(path, Object.assign({}, options, { headers: headers, credentials: 'same-origin' }));
    var data;
    try { data = await response.json(); } catch (e) { data = { success: false, message: '响应不是合法 JSON' }; }
    if (!response.ok || data.success === false) throw new Error(data.message || ('HTTP ' + response.status));
    return data;
  }

  function statusBadge(status) {
    var cls = status === 'ACTIVE' ? 'ok' : (status === 'DEACTIVATED' ? 'danger' : 'warn');
    return '<span class="badge ' + cls + '">' + escapeHtml(status) + '</span>';
  }

  async function loadInstances() {
    var data = await api('/api/admin/instances');
    var rows = (data.instances || []).map(function (i) {
      return '<tr>'
        + '<td>' + i.id + '</td>'
        + '<td class="mono">' + escapeHtml(i.platformOrderNo) + '</td>'
        + '<td class="mono">' + escapeHtml(i.platformInstanceId || '未绑定') + '</td>'
        + '<td class="mono">' + escapeHtml(i.platformUserNo) + '</td>'
        + '<td>' + statusBadge(i.status) + '</td>'
        + '<td>' + escapeHtml(formatTime(i.expireTime)) + '</td>'
        + '<td class="row">'
        + '<button type="button" class="small impersonate" data-id="' + i.id + '">以租户身份进入</button>'
        + '<button type="button" class="small secondary use-order" data-order="' + escapeHtml(i.platformOrderNo) + '">生成入口</button>'
        + '</td></tr>';
    }).join('');
    document.getElementById('instanceRows').innerHTML = rows || '<tr><td colspan="7" class="empty">暂无实例，请先用模拟回调创建一条开通实例</td></tr>';
  }

  async function loadEvents() {
    var data = await api('/api/admin/events');
    document.getElementById('eventRows').innerHTML = (data.events || []).map(function (e) {
      return '<tr><td>' + e.id + '</td><td>' + escapeHtml(e.event_type) + '</td>'
        + '<td class="mono">' + escapeHtml(e.platform_instance_id || '') + '</td>'
        + '<td class="mono">' + escapeHtml(e.platform_order_no || '') + '</td>'
        + '<td>' + escapeHtml(e.status) + '</td><td>' + escapeHtml(formatTime(e.created_at)) + '</td></tr>';
    }).join('') || '<tr><td colspan="6" class="empty">暂无事件</td></tr>';
  }

  async function loadAlerts() {
    var data = await api('/api/admin/alerts');
    document.getElementById('alertRows').innerHTML = (data.alerts || []).map(function (a) {
      return '<tr><td>' + escapeHtml(a.kind) + '</td><td>' + escapeHtml(a.detail) + '</td>'
        + '<td>' + escapeHtml(a.client_ip) + '</td><td>' + escapeHtml(formatTime(a.created_at)) + '</td></tr>';
    }).join('') || '<tr><td colspan="4" class="empty">暂无告警</td></tr>';
  }

  document.querySelectorAll('.tabs button').forEach(function (button) {
    button.addEventListener('click', async function () {
      document.querySelectorAll('.tabs button').forEach(function (b) { b.classList.remove('active'); });
      document.querySelectorAll('.tab-panel').forEach(function (p) { p.classList.remove('active'); });
      button.classList.add('active');
      document.getElementById('panel-' + button.dataset.tab).classList.add('active');
      try {
        if (button.dataset.tab === 'instances') await loadInstances();
        if (button.dataset.tab === 'events') await loadEvents();
        if (button.dataset.tab === 'alerts') await loadAlerts();
      } catch (e) { notice(e.message, true); }
    });
  });

  document.addEventListener('click', async function (event) {
    var target = event.target;
    if (target.classList.contains('use-order')) {
      document.getElementById('linkOrder').value = target.dataset.order || '';
      document.querySelector('.tabs button[data-tab="tools"]').click();
    }
    if (target.classList.contains('impersonate')) {
      try {
        await api('/api/admin/impersonate', {
          method: 'POST', body: JSON.stringify({ instanceId: Number(target.dataset.id) })
        });
        window.open('/app', '_blank');
        notice('已为本地浏览器建立租户会话，新标签页将进入用户端。', false);
      } catch (e) { notice(e.message, true); }
    }
  });

  document.getElementById('simulate').addEventListener('click', async function () {
    try {
      var eventType = document.getElementById('simEvent').value;
      var payload = JSON.parse(document.getElementById('simPayload').value);
      payload.eventType = eventType;
      var data = await api('/api/admin/simulate', {
        method: 'POST', body: JSON.stringify({ eventType: eventType, payload: payload })
      });
      notice(JSON.stringify(data), !data.success);
      await loadInstances();
    } catch (e) { notice(e.message, true); }
  });

  document.getElementById('makeLink').addEventListener('click', async function () {
    try {
      var payload = {
        platformOrderNo: document.getElementById('linkOrder').value,
        platformInstanceId: document.getElementById('linkInstance').value || undefined,
        platformUserNo: document.getElementById('linkUser').value || undefined,
        platformEntry: document.getElementById('linkEntry').value
      };
      var data = await api('/api/admin/entry-link', { method: 'POST', body: JSON.stringify(payload) });
      document.getElementById('linkResult').innerHTML = (data.warning
        ? '<div class="notice warn">' + escapeHtml(data.warning) + '</div>' : '')
        + '<p><a href="' + escapeHtml(data.url) + '" target="_blank">' + escapeHtml(data.url) + '</a></p>';
      notice('签名入口链接已生成，5 分钟内有效。', false);
    } catch (e) { notice(e.message, true); }
  });

  document.getElementById('logout').addEventListener('click', async function () {
    try {
      await api('/api/admin/logout', { method: 'POST', body: '{}' });
      location.href = '/admin/login';
    } catch (e) { notice(e.message, true); }
  });

  async function init() {
    try {
      var session = await api('/api/admin/session');
      if (!session.authenticated) { location.href = '/admin/login'; return; }
      state.csrf = session.csrfToken;
      await loadInstances();
    } catch (e) { notice(e.message, true); }
  }

  init();
})();
