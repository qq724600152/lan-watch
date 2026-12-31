(() => {
  'use strict';
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);

  const SEVERITY_TEXT = {
    ok: '正常', warn: '将到期', critical: '紧急', expired: '已过期',
    error: '检查失败', unchecked: '待检查',
  };

  let mounted = false;
  let items = [];
  let lastFocused = null;
  let savedOverflow = '';
  let onChange = null;

  const $ = (id) => document.getElementById(id);

  function trapTab(event, overlay) {
    const items = [...overlay.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
    )].filter((el) => el.offsetParent !== null);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    } else if (!overlay.contains(document.activeElement)) {
      event.preventDefault();
      first.focus();
    }
  }

  function mount() {
    if (mounted) return;
    mounted = true;
    const overlay = document.createElement('div');
    overlay.className = 'overlay';
    overlay.id = 'cert-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-labelledby', 'cert-title');
    overlay.hidden = true;
    overlay.innerHTML = `
      <div class="drawer">
        <div class="drawer-head">
          <h2 id="cert-title">证书监测 · 域名 / IP 到期与信息核对</h2>
          <button class="icon-btn" id="cert-close" type="button" aria-label="关闭">✕</button>
        </div>
        <p class="drawer-desc">对特定域名或 IP 的 TLS 证书做定期握手检查：剩余有效期、签发者、SAN、指纹一目了然。剩余天数按阈值分色——正常绿色、将到期黄色、紧急（默认 ≤7 天）橙红闪烁、过期红色闪烁，连接失败灰色并列出原因。</p>
        <div class="audit-summary" id="cert-summary"></div>
        <form id="cert-form">
          <div class="form-row">
            <label>域名或 IP（可含端口）<input type="text" id="cert-target" placeholder="example.com 或 10.0.0.5:8443" required></label>
            <button type="submit" class="btn btn-primary" id="cert-add">添加并检查</button>
          </div>
          <div class="form-row">
            <label>将到期阈值（天）<input type="number" id="cert-warn" min="1" max="365"></label>
            <label>紧急阈值（天）<input type="number" id="cert-critical" min="1" max="365"></label>
          </div>
          <button type="button" class="btn" id="cert-check-all">立即检查全部</button>
        </form>
        <div class="audit-list" id="cert-list"></div>
        <p class="form-msg" id="cert-msg"></p>
      </div>`;
    document.body.appendChild(overlay);

    $('cert-close').addEventListener('click', () => close());
    overlay.addEventListener('click', (event) => { if (event.target === overlay) close(); });
    document.addEventListener('keydown', (event) => {
      if (overlay.hidden) return;
      if (event.key === 'Tab') {
        if (event.defaultPrevented) return;
        trapTab(event, overlay);
        return;
      }
      if (event.key === 'Escape' && !event.defaultPrevented) {
        event.preventDefault();
        close();
      }
    });
    $('cert-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const input = $('cert-target');
      const raw = input.value.trim();
      if (!raw) return;
      try {
        // PUT /api/certs 为全量替换语义：合并现有目标后整体提交
        const merged = [...new Set([...items.map((r) => `${r.host}:${r.port}`), raw])];
        const res = await fetch('/api/certs', {
          method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ targets: merged }),
        });
        const result = await res.json();
        if (!res.ok) throw new Error(result.error || '添加失败');
        input.value = '';
        notify(result.message || '已添加');
        await load();
        if (onChange) onChange();
      } catch (err) { notify(err.message, true); }
    });
    $('cert-check-all').addEventListener('click', async () => {
      try {
        const res = await fetch('/api/certs/check', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
        });
        const result = await res.json();
        if (!res.ok) throw new Error(result.error || '触发失败');
        notify(result.message || '已触发');
        setTimeout(() => { load(); }, 3000);
        if (onChange) onChange();
      } catch (err) { notify(err.message, true); }
    });
    $('cert-form').addEventListener('change', () => {
      const warn = Number($('cert-warn').value);
      const critical = Number($('cert-critical').value);
      if (!warn || !critical) return;
      fetch('/api/config', {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cert_warn_days: warn, cert_critical_days: critical }),
      }).then((res) => { if (res.ok) notify('告警阈值已保存并即时生效'); });
    });
    $('cert-list').addEventListener('click', async (event) => {
      const check = event.target.closest('button[data-host]');
      if (check) {
        try {
          const res = await fetch('/api/certs/check', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ host: check.dataset.host, port: Number(check.dataset.port) || undefined }),
          });
          const result = await res.json();
          if (!res.ok) throw new Error(result.error || '检查失败');
          notify(`已更新 ${check.dataset.host}:${check.dataset.port}`);
          await load();
          if (onChange) onChange();
        } catch (err) { notify(err.message, true); }
        return;
      }
      const del = event.target.closest('button[data-remove]');
      if (del) {
        try {
          // 全量替换语义：去掉该目标后提交剩余列表
          const rest = items
            .filter((r) => `${r.host}:${r.port}` !== del.dataset.remove)
            .map((r) => `${r.host}:${r.port}`);
          const res = await fetch('/api/certs', {
            method: 'PUT', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ targets: rest }),
          });
          const result = await res.json();
          if (!res.ok) throw new Error(result.error || '删除失败');
          notify('已删除');
          await load();
          if (onChange) onChange();
        } catch (err) { notify(err.message, true); }
      }
    });
    const btn = $('btn-certs');
    if (btn) btn.addEventListener('click', () => open());
  }

  function notify(message, isError = false) {
    const msg = $('cert-msg');
    if (msg) { msg.textContent = message; msg.style.color = isError ? 'var(--red)' : 'var(--green)'; }
    if (typeof window.showToast === 'function') window.showToast(message);
  }

  function daysText(item) {
    if (item.severity === 'unchecked') return '待检查';
    if (item.severity === 'error') return item.error || '检查失败';
    if (item.days_left === null || item.days_left === undefined) return '--';
    return item.days_left < 0 ? `已过期 ${-item.days_left} 天` : `剩余 ${item.days_left} 天`;
  }

  function render(data) {
    const sum = $('cert-summary');
    if (sum && data.summary) {
      const s = data.summary;
      sum.innerHTML = `
        <div class="audit-chip"><span>监测目标</span><b>${esc(s.total ?? 0)}</b></div>
        <div class="audit-chip"><span>正常</span><b>${esc(s.ok ?? 0)}</b></div>
        <div class="audit-chip medium"><span>将到期</span><b>${esc(s.warn ?? 0)}</b></div>
        <div class="audit-chip high"><span>紧急</span><b>${esc((s.critical ?? 0) + (s.expired ?? 0))}</b></div>
        <div class="audit-chip"><span>检查失败</span><b>${esc(s.error ?? 0)}</b></div>`;
      if (data.thresholds) {
        $('cert-warn').value = data.thresholds.warn;
        $('cert-critical').value = data.thresholds.critical;
      }
    }
    items = data.statuses || [];
    const box = $('cert-list');
    if (!box) return;
    if (!items.length) {
      box.innerHTML = '<div class="audit-empty">尚未添加证书监测目标。填写域名或 IP（可含端口）后点击「添加并检查」。</div>';
      return;
    }
    box.innerHTML = items.map((item) => {
      const key = `${item.host}:${item.port}`;
      return `
      <div class="cert-row sev-${esc(item.severity)}${item.severity === 'critical' || item.severity === 'expired' ? ' cert-flash' : ''}">
        <div class="audit-row-main">
          <div class="audit-row-head">
            <b class="mono">${esc(key)}</b>
            <span class="cert-badge sev-${esc(item.severity)}">${esc(SEVERITY_TEXT[item.severity] || item.severity)}</span>
            ${item.severity !== 'error' && item.severity !== 'unchecked' ? `<b class="cert-days">${esc(daysText(item))}</b>` : ''}
          </div>
          ${item.subject ? `<div class="audit-row-reason">subject: ${esc(item.subject)} · 签发者: ${esc(item.issuer || '--')}</div>` : ''}
          ${item.error ? `<div class="audit-row-reason">⚠ ${esc(item.error)}</div>` : ''}
          <div class="audit-row-mac">
            ${item.not_after ? `<span>到期 ${esc(fmtTime(item.not_after))}</span>` : ''}
            ${item.not_before ? `<span>生效 ${esc(fmtTime(item.not_before))}</span>` : ''}
            <span>检查 ${esc(fmtTime(item.checked_at))}</span>
          </div>
          ${item.san?.length ? `<div class="audit-row-mac"><span>SAN: ${esc(item.san.slice(0, 6).join(', '))}${item.san.length > 6 ? ` 等 ${item.san.length} 项` : ''}</span></div>` : ''}
          ${item.fingerprint ? `<div class="audit-row-mac"><span class="cert-fp">SHA256 ${esc(item.fingerprint.slice(0, 47))}…</span></div>` : ''}
        </div>
        <button type="button" class="btn" data-host="${esc(item.host)}" data-port="${esc(item.port)}">检查</button>
        <button type="button" class="btn" data-remove="${esc(key)}">删除</button>
      </div>`;
    }).join('');
  }

  function fmtTime(ms) {
    if (!ms) return '--';
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  async function load() {
    try {
      const res = await fetch('/api/certs', { cache: 'no-store' });
      if (!res.ok) {
        notify(`读取证书状态失败（HTTP ${res.status}）`, true);
        return;
      }
      render(await res.json());
    } catch (err) {
      console.error('读取证书监测失败:', err);
      notify(`读取证书监测失败: ${err.message}`, true);
    }
  }

  function close() {
    const overlay = $('cert-overlay');
    if (!overlay || overlay.hidden) return;
    overlay.hidden = true;
    $('cert-msg').textContent = '';
    document.body.style.overflow = savedOverflow;
    if (lastFocused?.isConnected) lastFocused.focus();
    lastFocused = null;
  }

  async function open() {
    mount();
    const overlay = $('cert-overlay');
    if (!overlay.hidden) { await load(); return; }
    lastFocused = document.activeElement;
    savedOverflow = document.body.style.overflow;
    overlay.hidden = false;
    document.body.style.overflow = 'hidden';
    await load();
    $('cert-target').focus();
  }

  window.CertUI = {
    init(callback) { onChange = callback; mount(); },
    open, close, load,
  };
})();
