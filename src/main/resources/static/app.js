(function () {
  'use strict';

  var PAGE_SIZE = 10;
  var state = {
    session: null,
    csrf: null,
    accounts: [],
    keyword: '',
    page: 1,
    readOnly: false,
    refreshing: false,
    mode: 'secret',
    qrResult: null,
    toastTimer: null
  };

  function showError(message) {
    var box = document.getElementById('notice');
    box.textContent = message;
    box.hidden = false;
  }

  function clearError() {
    document.getElementById('notice').hidden = true;
  }

  function toast(message, type) {
    var box = document.getElementById('toast');
    box.textContent = message;
    box.className = 'toast ' + (type || 'ok');
    box.hidden = false;
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(function () { box.hidden = true; }, 2600);
  }

  async function api(path, options) {
    options = options || {};
    var headers = Object.assign({}, options.headers || {});
    if (options.body && !(options.body instanceof FormData)) headers['Content-Type'] = 'application/json';
    var method = (options.method || 'GET').toUpperCase();
    if (state.csrf && method !== 'GET' && method !== 'HEAD') headers['X-CSRF-Token'] = state.csrf;
    var response = await fetch(path, Object.assign({}, options, { headers: headers, credentials: 'same-origin' }));
    var data;
    try { data = await response.json(); } catch (e) { data = { success: false, message: '响应不是合法 JSON' }; }
    if (!response.ok || data.success === false) throw new Error(data.message || ('HTTP ' + response.status));
    return data;
  }

  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function pad(n) { return n < 10 ? '0' + n : String(n); }

  function formatTime(epoch) {
    if (!epoch) return '—';
    var date = new Date(epoch);
    return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate())
      + ' ' + pad(date.getHours()) + ':' + pad(date.getMinutes());
  }

  function statusText(status) {
    if (status === 'PENDING_PROVISION') return '开通处理中';
    if (status === 'DEACTIVATED') return '已停用';
    if (status === 'ACTIVE') return '正常';
    return status || '—';
  }

  function setText(id, value) {
    var element = document.getElementById(id);
    if (element) element.textContent = value;
  }

  function renderSession() {
    var s = state.session;
    setText('userBadge', s.userNo || '用户');
    setText('sideInstance', s.instanceNo || '—');
    setText('sideExpiry', s.expireTime ? formatTime(s.expireTime) : '长期有效');
    setText('detailUser', s.userNo || '—');
    setText('detailInstance', s.instanceNo || '—');
    setText('detailApp', s.appName || '—');
    setText('statStatus', statusText(s.status));
    setText('statExpiry', s.expireTime ? formatTime(s.expireTime) : '长期有效');
    setText('statOrder', s.platformOrderNo || '—');
    setText('statAccounts', String(state.accounts.length));

    var status = document.getElementById('statusBadge');
    if (s.readOnly) {
      status.textContent = '已到期（只读）';
      status.className = 'badge warn';
      showError('实例已到期，当前为只读模式：可以查看验证码，但不能新增或修改账号。续费后请从平台重新进入。');
    } else if (s.status === 'PENDING_PROVISION') {
      status.textContent = '开通处理中';
      status.className = 'badge warn';
    } else {
      status.textContent = '服务正常';
      status.className = 'badge ok';
    }
    if (new URLSearchParams(location.search).get('entry') === 'admin') {
      document.getElementById('userBadge').title = '平台管理后台入口';
    }
  }

  function visibleAccounts() {
    var keyword = state.keyword.trim().toLowerCase();
    if (!keyword) return state.accounts;
    return state.accounts.filter(function (a) {
      return (a.label || '').toLowerCase().indexOf(keyword) >= 0
        || (a.issuer || '').toLowerCase().indexOf(keyword) >= 0;
    });
  }

  function renderAccounts() {
    var list = visibleAccounts();
    var pages = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
    if (state.page > pages) state.page = pages;
    var start = (state.page - 1) * PAGE_SIZE;
    var rows = list.slice(start, start + PAGE_SIZE);

    setText('countBadge', '共 ' + list.length + ' 条记录');
    setText('pageInfo', state.page + ' / ' + pages);
    document.getElementById('prevPage').disabled = state.page <= 1;
    document.getElementById('nextPage').disabled = state.page >= pages;

    var tbody = document.getElementById('accountRows');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty">'
        + (state.keyword ? '没有匹配的账号记录' : '暂无账号，点击「新增账号」开始添加 TOTP 密钥。')
        + '</td></tr>';
      return;
    }

    var locked = state.readOnly || state.session.status === 'DEACTIVATED';
    tbody.innerHTML = rows.map(function (a) {
      var remaining = Math.max(0, Math.ceil((a.expiresAt - Date.now()) / 1000));
      var percent = Math.max(0, Math.min(100, remaining * 100 / a.period));
      return '<tr data-uuid="' + escapeHtml(a.uuid) + '">'
        + '<td class="strong">' + escapeHtml(a.label) + '</td>'
        + '<td>' + escapeHtml(a.issuer || '—') + '</td>'
        + '<td><span class="code-value">' + escapeHtml(a.code) + '</span></td>'
        + '<td class="muted">' + escapeHtml(a.algorithm) + ' / ' + a.digits + ' 位 / ' + a.period + ' 秒</td>'
        + '<td><div class="countdown" data-countdown="' + a.expiresAt + '" data-period="' + a.period + '">剩余 ' + remaining + ' 秒</div>'
        + '<div class="mini-track"><div class="mini-fill" data-progress="' + a.expiresAt + '" data-period="' + a.period + '" style="width:' + percent + '%"></div></div></td>'
        + '<td class="muted">' + formatTime(a.createdAt) + '</td>'
        + '<td class="actions">'
        + '<button type="button" class="small secondary" data-action="copy">复制</button>'
        + '<button type="button" class="small secondary" data-action="edit">查看/编辑</button>'
        + '</td></tr>';
    }).join('');
    setText('statAccounts', String(state.accounts.length));
  }

  function tick() {
    if (state.refreshing) return;
    var needReload = false;
    document.querySelectorAll('[data-countdown]').forEach(function (el) {
      var expiresAt = Number(el.getAttribute('data-countdown'));
      var period = Number(el.getAttribute('data-period')) || 30;
      var remaining = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
      el.textContent = '剩余 ' + remaining + ' 秒';
      if (remaining === 0) needReload = true;
      var row = el.closest('tr');
      var fill = row ? row.querySelector('[data-progress]') : null;
      if (fill) fill.style.width = Math.max(0, Math.min(100, remaining * 100 / period)) + '%';
    });
    if (needReload) loadAccounts();
  }

  async function loadAccounts() {
    state.refreshing = true;
    try {
      var data = await api('/api/totp/accounts');
      state.accounts = data.accounts || [];
      state.readOnly = !!data.readOnly;
      renderAccounts();
      setText('statAccounts', String(state.accounts.length));
    } catch (e) {
      showError(e.message);
    } finally {
      state.refreshing = false;
    }
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    var area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    document.body.removeChild(area);
    return Promise.resolve();
  }

  function ensureWritable() {
    if (state.readOnly || (state.session && state.session.status === 'DEACTIVATED')) {
      toast('当前实例不可修改数据', 'error');
      return false;
    }
    clearError();
    return true;
  }

  function setSelectValue(id, value) {
    var select = document.getElementById(id);
    var text = String(value);
    var exists = Array.prototype.some.call(select.options, function (option) { return option.value === text; });
    if (!exists) {
      var option = document.createElement('option');
      option.value = text;
      option.textContent = text;
      select.appendChild(option);
    }
    select.value = text;
  }

  function setMode(mode) {
    state.mode = mode;
    document.querySelectorAll('input[name="secretMode"]').forEach(function (radio) {
      radio.checked = radio.value === mode;
    });
    document.querySelectorAll('.mode-panel').forEach(function (panel) {
      panel.hidden = panel.getAttribute('data-mode') !== mode;
    });
    var fromLink = mode === 'uri';
    ['formDigits', 'formPeriod', 'formAlgorithm'].forEach(function (id) {
      document.getElementById(id).disabled = fromLink;
    });
    clearError();
  }

  function clearQrResult() {
    state.qrResult = null;
    var box = document.getElementById('qrResult');
    box.textContent = '';
    box.hidden = true;
  }

  function setSecretVisible(visible) {
    var input = document.getElementById('viewSecret');
    var button = document.getElementById('toggleSecretBtn');
    input.type = visible ? 'text' : 'password';
    button.textContent = visible ? '隐藏' : '显示';
  }

  async function openModal(editing, account) {
    document.getElementById('editUuid').value = editing ? account.uuid : '';
    document.getElementById('modalTitle').textContent = editing ? '查看/编辑账号' : '新增账号';
    document.getElementById('secretFields').hidden = editing;
    document.getElementById('editMeta').hidden = !editing;
    document.getElementById('formLabel').value = editing ? (account.label || '') : '';
    document.getElementById('formIssuer').value = editing ? (account.issuer || '') : '';
    document.getElementById('formSecret').value = '';
    document.getElementById('formUri').value = '';
    document.getElementById('formQrFile').value = '';
    document.getElementById('viewSecret').value = '';
    document.getElementById('viewAlgorithm').value = '';
    document.getElementById('viewDigitsPeriod').value = '';
    setSecretVisible(false);
    setSelectValue('formDigits', editing ? account.digits : 6);
    setSelectValue('formPeriod', editing ? account.period : 30);
    setSelectValue('formAlgorithm', editing ? (account.algorithm || 'SHA1') : 'SHA1');
    clearQrResult();
    setMode('secret');
    document.getElementById('modal').hidden = false;
    if (editing) {
      try {
        var data = await api('/api/totp/accounts/' + encodeURIComponent(account.uuid) + '/export');
        var info = data.account;
        document.getElementById('formLabel').value = info.label || '';
        document.getElementById('formIssuer').value = info.issuer || '';
        document.getElementById('viewSecret').value = info.secret || '';
        document.getElementById('viewAlgorithm').value = info.algorithm || '';
        document.getElementById('viewDigitsPeriod').value = (info.digits || '') + ' 位 / ' + (info.period || '') + ' 秒';
      } catch (e) {
        closeModal();
        showError(e.message);
        return;
      }
    }
    document.getElementById('formLabel').focus();
  }

  async function parseQrImage() {
    var input = document.getElementById('formQrFile');
    var file = input.files && input.files[0];
    if (!file) {
      showError('请先选择二维码图片');
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      showError('二维码图片不能超过 2MB');
      return;
    }
    var button = document.getElementById('parseQrBtn');
    button.disabled = true;
    button.textContent = '识别中…';
    clearError();
    clearQrResult();
    try {
      var form = new FormData();
      form.append('file', file);
      var data = await api('/api/totp/qrcode/parse', { method: 'POST', body: form });
      state.qrResult = data;
      if (!document.getElementById('formLabel').value.trim() && data.label) {
        document.getElementById('formLabel').value = data.label;
      }
      if (!document.getElementById('formIssuer').value.trim() && data.issuer) {
        document.getElementById('formIssuer').value = data.issuer;
      }
      setSelectValue('formDigits', data.digits);
      setSelectValue('formPeriod', data.period);
      setSelectValue('formAlgorithm', data.algorithm || 'SHA1');
      var name = [data.issuer, data.label].filter(function (value) { return !!value; }).join(' / ');
      var box = document.getElementById('qrResult');
      box.textContent = data.type === 'URI'
        ? '已识别设置链接' + (name ? '：' + name : '') + '，请核对账号名称后保存。'
        : '已识别 Base32 密钥' + (name ? '：' + name : '') + '，请填写账号名称后保存。';
      box.hidden = false;
      toast('二维码识别成功');
    } catch (e) {
      showError(e.message);
    } finally {
      button.disabled = false;
      button.textContent = '识别二维码';
    }
  }

  function closeModal() {
    document.getElementById('modal').hidden = true;
  }

  function switchView(view) {
    var names = { accounts: '账号管理', overview: '使用概览', about: '系统信息' };
    var name = names[view] ? view : 'accounts';
    document.querySelectorAll('.view').forEach(function (el) {
      el.classList.toggle('active', el.id === 'view-' + name);
    });
    document.querySelectorAll('.menu-item').forEach(function (el) {
      el.classList.toggle('active', el.getAttribute('data-view') === name);
    });
    setText('crumbCurrent', names[name]);
    document.getElementById('sidebar').classList.remove('open');
    if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
  }

  document.addEventListener('click', async function (event) {
    var target = event.target;

    var menu = target.closest ? target.closest('.menu-item') : null;
    if (menu) {
      switchView(menu.getAttribute('data-view'));
      return;
    }

    if (target.id === 'menuToggle') {
      document.getElementById('sidebar').classList.toggle('open');
      return;
    }
    if (target.id === 'modalClose' || target.id === 'modalCancel') {
      closeModal();
      return;
    }
    if (target.id === 'addAccountBtn') {
      if (ensureWritable()) await openModal(false, null);
      return;
    }
    if (target.id === 'refreshBtn') {
      await loadAccounts();
      toast('列表已刷新');
      return;
    }
    if (target.id === 'parseQrBtn') {
      await parseQrImage();
      return;
    }
    if (target.id === 'toggleSecretBtn') {
      var input = document.getElementById('viewSecret');
      setSecretVisible(input.type === 'password');
      return;
    }
    if (target.id === 'copySecretBtn') {
      var secret = document.getElementById('viewSecret').value;
      if (!secret) { showError('密钥尚未加载'); return; }
      await copyText(secret);
      toast('密钥已复制，请妥善保管');
      return;
    }
    if (target.id === 'prevPage' && state.page > 1) {
      state.page -= 1;
      renderAccounts();
      return;
    }
    if (target.id === 'nextPage') {
      var pages = Math.max(1, Math.ceil(visibleAccounts().length / PAGE_SIZE));
      if (state.page < pages) {
        state.page += 1;
        renderAccounts();
      }
      return;
    }

    var button = target.closest ? target.closest('button[data-action]') : null;
    if (!button) return;
    var row = button.closest('tr[data-uuid]');
    if (!row) return;
    var uuid = row.getAttribute('data-uuid');
    var account = state.accounts.find(function (a) { return a.uuid === uuid; });
    if (!account) return;
    try {
      var action = button.getAttribute('data-action');
      if (action === 'copy') {
        await copyText(account.code);
        toast('验证码已复制');
      } else if (action === 'edit') {
        await openModal(true, account);
      }
    } catch (e) {
      showError(e.message);
    }
  });

  document.getElementById('accountForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    if (!ensureWritable()) return;
    var button = document.getElementById('modalSubmit');
    var uuid = document.getElementById('editUuid').value;
    button.disabled = true;
    try {
      if (uuid) {
        await api('/api/totp/accounts/' + encodeURIComponent(uuid), {
          method: 'PUT',
          body: JSON.stringify({
            label: document.getElementById('formLabel').value,
            issuer: document.getElementById('formIssuer').value
          })
        });
        toast('账号已更新');
      } else {
        var payload = {
          label: document.getElementById('formLabel').value,
          issuer: document.getElementById('formIssuer').value
        };
        if (state.mode === 'uri') {
          var uri = document.getElementById('formUri').value.trim();
          if (!uri) throw new Error('请粘贴 otpauth:// 设置链接，或切换为普通密钥 / 二维码图片');
          payload.uri = uri;
        } else if (state.mode === 'qr') {
          if (!state.qrResult) throw new Error('请先点击「识别二维码」');
          if (state.qrResult.type === 'URI') {
            payload.uri = state.qrResult.uri;
          } else {
            payload.secret = state.qrResult.secret;
            payload.digits = Number(document.getElementById('formDigits').value);
            payload.period = Number(document.getElementById('formPeriod').value);
            payload.algorithm = document.getElementById('formAlgorithm').value;
          }
        } else {
          var secret = document.getElementById('formSecret').value.trim();
          if (!secret) throw new Error('请填写 Base32 密钥，或切换为设置链接 / 二维码图片');
          payload.secret = secret;
          payload.digits = Number(document.getElementById('formDigits').value);
          payload.period = Number(document.getElementById('formPeriod').value);
          payload.algorithm = document.getElementById('formAlgorithm').value;
        }
        await api('/api/totp/accounts', { method: 'POST', body: JSON.stringify(payload) });
        toast('账号已新增');
      }
      document.getElementById('accountForm').reset();
      closeModal();
      state.page = 1;
      await loadAccounts();
    } catch (e) {
      showError(e.message);
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById('modal').addEventListener('click', function (event) {
    if (event.target.id === 'modal') closeModal();
  });

  document.querySelectorAll('input[name="secretMode"]').forEach(function (radio) {
    radio.addEventListener('change', function (event) {
      if (event.target.checked) setMode(event.target.value);
    });
  });

  document.getElementById('search').addEventListener('input', function (event) {
    state.keyword = event.target.value;
    state.page = 1;
    renderAccounts();
  });

  window.addEventListener('hashchange', function () {
    switchView(location.hash.replace('#', ''));
  });

  async function init() {
    try {
      state.session = await api('/api/session');
      if (!state.session.authenticated) {
        location.href = '/enter';
        return;
      }
      state.csrf = state.session.csrfToken;
      await loadAccounts();
      renderSession();
      renderAccounts();
      switchView(location.hash.replace('#', '') || 'accounts');
      setInterval(tick, 1000);
      setInterval(function () { if (!state.refreshing) loadAccounts(); }, 15000);
    } catch (e) {
      showError(e.message);
    }
  }

  init();
})();
