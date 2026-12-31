(() => {
  'use strict';
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);

  const SEVERITY_TEXT = {
    ok: '正常', warn: '将到期', critical: '紧急', expired: '已过期',
    error: '检查失败', unchecked: '待检查', not_applicable: '非域名',
    no_data: '注册局未提供',
  };
  let items = [];
  let domains = [];
  let summary = {};
  let thresholds = {};
  let filter = 'all';

  const $ = (id) => document.getElementById(id);

  let toastTimer = null;
  function notify(message, isError = false) {
    const msg = $('cert-msg');
    if (msg) { msg.textContent = message; msg.style.color = isError ? 'var(--red)' : 'var(--green)'; }
    // 顶部悬浮 Toast：长列表下页面底部的消息不可见，检查结果必须即时直观可见
    const el = $('cert-toast');
    if (el) {
      el.textContent = message;
      el.className = 'cert-toast show' + (isError ? ' error' : '');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => el.classList.remove('show'), 4500);
    }
  }

  // 检查完成后把被检查的行滚动到视口中央并高亮，配合顶部 Toast 直观呈现结果
  function flashRow(key) {
    const row = [...document.querySelectorAll('#cert-list .row')]
      .find((r) => r.dataset.key === key);
    if (!row) return;
    row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    row.classList.add('just-checked');
    setTimeout(() => row.classList.remove('just-checked'), 2500);
  }

  function fmtTime(ms) {
    if (!ms) return '--';
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function badge(severity, prefix) {
    return `<span class="badge sev-${esc(severity)}">${esc(prefix)}${esc(SEVERITY_TEXT[severity] || severity)}</span>`;
  }

  function daysText(days) {
    if (days === null || days === undefined) return '--';
    return days < 0 ? `已过期 ${-days} 天` : `剩余 ${days} 天`;
  }

  function renderSummary() {
    const urgent = (summary.critical ?? 0) + (summary.expired ?? 0);
    const domainUrgent = domains.filter((d) => ['critical', 'expired'].includes(d.severity)).length;
    $('cert-summary').innerHTML = `
      <div class="chip"><span>监测目标</span><b>${esc(summary.total ?? 0)}</b></div>
      <div class="chip"><span>证书正常</span><b class="green">${esc(summary.ok ?? 0)}</b></div>
      <div class="chip warn"><span>证书将到期</span><b>${esc(summary.warn ?? 0)}</b></div>
      <div class="chip high"><span>证书紧急/过期</span><b>${esc(urgent)}</b></div>
      <div class="chip"><span>域名正常</span><b class="green">${esc(domains.filter((d) => d.severity === 'ok').length)}</b></div>
      <div class="chip warn"><span>域名将到期</span><b>${esc(domains.filter((d) => d.severity === 'warn').length)}</b></div>
      <div class="chip high"><span>域名紧急/过期</span><b>${esc(domainUrgent)}</b></div>
      <div class="chip"><span>失败</span><b>${esc(summary.error ?? 0)}</b></div>
      <div class="chip"><span>最紧急剩余</span><b>${esc(summary.min_days_left ?? '--')}</b></div>`;
    document.title = urgent + domainUrgent > 0
      ? `⚠ 证书与域名监测（${urgent + domainUrgent} 项告警）`
      : 'LAN Watch · 证书与域名监测';
  }

  function visibleRows() {
    return items.filter((item) => {
      const dom = domains.find((d) => d.host === item.host);
      switch (filter) {
        case 'cert-problem':
          return ['warn', 'critical', 'expired'].includes(item.severity);
        case 'domain-problem':
          return dom && ['warn', 'critical', 'expired'].includes(dom.severity);
        case 'error':
          return item.severity === 'error' || (dom && dom.severity === 'error');
        default:
          return true;
      }
    });
  }

  function renderRows() {
    const box = $('cert-list');
    if (!box) return;
    const rows = visibleRows();
    if (!rows.length) {
      box.innerHTML = '<div class="empty">当前筛选下没有监测目标。在上方添加域名或 IP 后开始检查。</div>';
      return;
    }
    box.innerHTML = rows.map((item) => {
      const dom = domains.find((d) => d.host === item.host);
      const flash = ['critical', 'expired'].includes(item.severity)
        || (dom && ['critical', 'expired'].includes(dom.severity));
      const domainRows = dom && dom.source !== 'not_applicable' ? [
        `<div class="kv"><span>域名注册到期</span><b>${badge(dom.severity, '域名 · ')} ${esc(daysText(dom.days_left))}（${esc(fmtTime(dom.expiration))}）</b></div>`,
        dom.queried_name && dom.queried_name !== item.host
          ? `<div class="kv"><span>按注册域查询</span><b>${esc(dom.queried_name)}（子域无独立注册数据）</b></div>` : '',
        dom.registrar ? `<div class="kv"><span>注册商</span><b>${esc(dom.registrar)}</b></div>` : '',
        dom.nameservers.length
          ? `<div class="kv"><span>DNS 服务商</span><b>${esc(dom.dns_provider || '自宿主 NS（无第三方服务商）')}</b><span class="ns">${esc(dom.nameservers.slice(0, 4).join(', '))}${dom.nameservers.length > 4 ? ` 等 ${dom.nameservers.length} 台` : ''}</span></div>`
          : '',
        dom.last_error ? `<div class="kv warn-text"><span>⚠ 最近失败（连续 ${dom.error_count} 次，成功数据保持不变）</span><b>${esc(dom.last_error)}</b></div>` : '',
        `<div class="kv"><span>域名数据检查时间</span><b>${esc(fmtTime(dom.checked_at))}</b></div>`,
      ].filter(Boolean).join('') : (dom ? '<div class="kv"><span>域名注册数据</span><b>IP 无注册概念，不适用</b></div>' : '');
      return `
      <article class="row sev-${esc(item.severity)}${flash ? ' flash' : ''}" data-key="${esc(item.host)}:${esc(item.port)}">
        <div class="row-head">
          <b class="mono">${esc(item.host)}${item.port !== 443 ? `:${item.port}` : ''}</b>
          ${badge(item.severity, '证书 · ')}
          <b class="days">${esc(item.severity === 'error' ? (item.error || '检查失败') : daysText(item.days_left))}</b>
          <span class="spacer"></span>
          <button type="button" class="btn" data-host="${esc(item.host)}" data-port="${esc(item.port)}">检查</button>
          <button type="button" class="btn" data-remove="${esc(item.host)}:${esc(item.port)}">删除</button>
        </div>
        ${item.subject ? `<div class="kv"><span>subject / 签发者</span><b>${esc(item.subject)} / ${esc(item.issuer || '--')}</b></div>` : ''}
        ${item.error ? `<div class="kv warn-text"><span>证书检查失败原因</span><b>${esc(item.error)}</b></div>` : ''}
        <div class="kv"><span>证书到期 / 生效</span><b>${item.not_after ? esc(fmtTime(item.not_after)) : '--'} / ${item.not_before ? esc(fmtTime(item.not_before)) : '--'}</b></div>
        ${item.san?.length ? `<div class="kv"><span>SAN</span><b>${esc(item.san.slice(0, 6).join(', '))}${item.san.length > 6 ? ` 等 ${item.san.length} 项` : ''}</b></div>` : ''}
        ${item.fingerprint ? `<div class="kv"><span>SHA256</span><b class="mono">${esc(item.fingerprint)}</b></div>` : ''}
        ${item.binding_note || ''}
        ${domainRows}
        <div class="kv muted"><span>证书检查时间</span><b>${esc(fmtTime(item.checked_at))}</b></div>
      </article>`;
    }).join('');
  }

  async function load() {
    try {
      const res = await fetch('/api/certs', { cache: 'no-store' });
      if (res.status === 401) { location.replace('/'); return; }
      if (!res.ok) {
        notify(`读取监测状态失败（HTTP ${res.status}）`, true);
        return;
      }
      const data = await res.json();
      items = data.statuses || [];
      domains = data.domains || [];
      summary = data.summary || {};
      thresholds = data.thresholds || {};
      $('cert-warn').value = thresholds.warn ?? 30;
      $('cert-critical').value = thresholds.critical ?? 7;
      $('cert-interval').value = Math.max(5, Math.round((thresholds.interval_secs ?? 21_600) / 60));
      renderSummary();
      renderRows();
      $('cert-fetch-error').hidden = true;
    } catch (err) {
      console.error('读取监测状态失败:', err);
      const chip = $('cert-fetch-error');
      chip.textContent = `读取失败: ${err.message}`;
      chip.hidden = false;
    }
  }

  function bind() {
    $('cert-refresh').addEventListener('click', () => load());
    $('cert-add-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const input = $('cert-target');
      const raw = input.value.trim();
      if (!raw) return;
      try {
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
      } catch (err) { notify(err.message, true); }
    });
    const params = ['cert-warn', 'cert-critical', 'cert-interval'];
    for (const id of params) {
      $(id).addEventListener('change', () => {
        const patch = {
          cert_warn_days: Number($('cert-warn').value) || undefined,
          cert_critical_days: Number($('cert-critical').value) || undefined,
          cert_check_interval_secs: Number($('cert-interval').value) * 60 || undefined,
        };
        fetch('/api/config', {
          method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(patch),
        }).then((res) => { if (res.ok) notify('参数已保存并即时生效'); });
      });
    }
    $('cert-check-all').addEventListener('click', async () => {
      const btn = $('cert-check-all');
      btn.textContent = '检查中…';
      btn.disabled = true;
      try {
        const res = await fetch('/api/certs/check', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
        });
        const result = await res.json();
        if (!res.ok) throw new Error(result.error || '触发失败');
        notify(result.message || '已触发');
        setTimeout(() => load(), 3000);
        setTimeout(() => load(), 8000);
      } catch (err) { notify(err.message, true); }
      finally { btn.textContent = '立即检查全部'; btn.disabled = false; }
    });
    $('cert-import-btn').addEventListener('click', () => $('cert-import').click());
    $('cert-import').addEventListener('change', async (event) => {
      const file = event.target.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        let list;
        try {
          const parsed = JSON.parse(text);
          list = Array.isArray(parsed) ? parsed : parsed.targets || [];
        } catch (_) {
          list = text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        }
        if (!Array.isArray(list) || !list.length) throw new Error('文件中没有可用目标');
        const merged = [...new Set([...items.map((r) => `${r.host}:${r.port}`),
          ...list.map((s) => String(s).trim()).filter(Boolean)])];
        const res = await fetch('/api/certs', {
          method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ targets: merged }),
        });
        const result = await res.json();
        if (!res.ok) throw new Error(result.error || '导入失败');
        notify(result.message || '已导入');
        await load();
      } catch (err) { notify(err.message, true); }
      finally { event.target.value = ''; }
    });
    $('cert-export').addEventListener('click', () => {
      const blob = new Blob(
        [JSON.stringify({ targets: items.map((r) => `${r.host}:${r.port}`) }, null, 2)],
        { type: 'application/json' },
      );
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'lan-watch-cert-targets.json';
      a.click();
      URL.revokeObjectURL(a.href);
    });
    $('cert-filters').addEventListener('click', (event) => {
      const btn = event.target.closest('button[data-filter]');
      if (!btn) return;
      filter = btn.dataset.filter;
      $('cert-filters').querySelectorAll('button').forEach((b) => b.classList.toggle('active', b === btn));
      renderRows();
    });
    $('cert-list').addEventListener('click', async (event) => {
      const check = event.target.closest('button[data-host]');
      if (check) {
        check.textContent = '检查中…';
        check.disabled = true;
        try {
          const res = await fetch('/api/certs/check', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ host: check.dataset.host, port: Number(check.dataset.port) || undefined }),
          });
          const result = await res.json();
          if (!res.ok) throw new Error(result.error || '检查失败');
          const s = result.status || {};
          const key = `${check.dataset.host}:${check.dataset.port}`;
          notify(`${key} 已更新：${s.severity === 'error' ? (s.error || '失败') : `剩余 ${s.days_left} 天`}`, s.severity === 'error');
          await load();
          flashRow(key);
        } catch (err) { notify(err.message, true); }
        finally { check.textContent = '检查'; check.disabled = false; }
        return;
      }
      const del = event.target.closest('button[data-remove]');
      if (del) {
        try {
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
        } catch (err) { notify(err.message, true); }
      }
    });
  }

  async function init() {
    bind();
    // 顶部悬浮 Toast：长列表下底部消息不可见，检查结果必须即时直观可见
    const toast = document.createElement('div');
    toast.id = 'cert-toast';
    toast.setAttribute('role', 'status');
    toast.setAttribute('aria-live', 'polite');
    document.body.appendChild(toast);
    try {
      const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
      const status = await res.json();
      if (status.needs_setup || !status.authenticated) {
        location.replace('/');
        return;
      }
    } catch (_) { /* 状态检查失败不阻塞加载，后续 API 401 会重定向 */ }
    await load();
    setInterval(() => load(), 30_000);
  }

  init();
})();
