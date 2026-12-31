(() => {
  'use strict';
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
  const KIND_TEXT = {
    mac_mismatch: '绑定不符', mac_conflict: 'MAC 冲突',
    disabled_online: '禁用在线', reserved_online: '保留在线',
    unplanned_online: '未规划在线', planned_offline: '已规划未在线',
  };
  const STATUS_TEXT = { assigned: '已分配', reserved: '保留', disabled: '禁用', unplanned: '未规划' };

  let mounted = false;
  let items = [];
  let summary = {};
  let filter = 'all';
  let lastFocused = null;
  let savedOverflow = '';
  let onChange = null;

  const $ = (id) => document.getElementById(id);

  // 弹窗内 Tab 焦点陷阱：把 Tab 循环限制在抽屉控件内（/wall 等页面没有主看板的全局陷阱）。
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
    overlay.id = 'audit-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-labelledby', 'audit-title');
    overlay.hidden = true;
    overlay.innerHTML = `
      <div class="drawer">
        <div class="drawer-head">
          <h2 id="audit-title">规划审计 · 差异核对与批量处理</h2>
          <button class="icon-btn" id="audit-close" type="button" aria-label="关闭">✕</button>
        </div>
        <p class="drawer-desc">对照静态规划（IP / MAC / 状态）与实测结果，集中处理绑定不符、MAC 冲突、违规在线、未规划在线与已规划未在线。勾选差异后可一键按实测建档、纳入规划、标记保留/禁用或删除备注。</p>
        <div class="audit-summary" id="audit-summary"></div>
        <div class="audit-filters" id="audit-filters">
          <button type="button" class="btn active" data-filter="all">全部</button>
          <button type="button" class="btn" data-filter="high">高危</button>
          <button type="button" class="btn" data-filter="unplanned_online">未规划在线</button>
          <button type="button" class="btn" data-filter="planned_offline">已规划未在线</button>
        </div>
        <div class="audit-batch" id="audit-batch">
          <span id="audit-selected">已选 0 项</span>
          <button type="button" class="btn btn-primary" data-batch="adopt_mac">按实测修正绑定</button>
          <button type="button" class="btn" data-batch="adopt_online">纳入规划</button>
          <button type="button" class="btn" data-batch="set_status" data-status="reserved">标记保留</button>
          <button type="button" class="btn" data-batch="set_status" data-status="disabled">标记禁用</button>
          <button type="button" class="btn" data-batch="delete">删除备注</button>
          <a class="btn" href="/api/export/audit?format=csv" title="下载差异整改清单（CSV）">导出 CSV</a>
          <a class="btn" href="/api/export/audit?format=json">导出 JSON</a>
        </div>
        <div class="audit-list" id="audit-list"></div>
        <p class="form-msg" id="audit-msg"></p>
      </div>`;
    document.body.appendChild(overlay);

    $('audit-close').addEventListener('click', () => close());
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
    $('audit-filters').addEventListener('click', (event) => {
      const btn = event.target.closest('button[data-filter]');
      if (!btn) return;
      filter = btn.dataset.filter;
      $('audit-filters').querySelectorAll('button').forEach((b) => b.classList.toggle('active', b === btn));
      render();
    });
    $('audit-batch').addEventListener('click', async (event) => {
      const btn = event.target.closest('button[data-batch]');
      if (!btn) return;
      const ips = visibleRows().map((r) => r.ip).filter((ip) =>
        [...$('audit-list').querySelectorAll(`input[data-ip="${CSS.escape(ip)}"]`)].some((el) => el.checked)
      );
      if (!ips.length) { notify('请先勾选要处理的差异 IP', true); return; }
      const body = { action: btn.dataset.batch, ips };
      if (btn.dataset.status) body.status = btn.dataset.status;
      try {
        const res = await fetch('/api/labels/batch', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        });
        const result = await res.json();
        if (!res.ok) throw new Error(result.error || '批量处理失败');
        notify(result.message || '已处理');
        await load();
        if (window.LabelsUI?.reload) window.LabelsUI.reload();
        if (onChange) onChange();
      } catch (err) { notify(err.message, true); }
    });
    $('audit-list').addEventListener('change', updateSelected);
    $('audit-list').addEventListener('click', (event) => {
      const btn = event.target.closest('button[data-edit-ip]');
      if (btn && window.LabelsUI) {
        close(true);
        window.LabelsUI.open(btn.dataset.editIp);
      }
    });
    const topBtn = $('btn-audit');
    if (topBtn) topBtn.addEventListener('click', () => open());
  }

  function notify(message, isError = false) {
    const msg = $('audit-msg');
    if (msg) { msg.textContent = message; msg.style.color = isError ? 'var(--red)' : 'var(--green)'; }
    if (typeof window.showToast === 'function') window.showToast(message);
  }

  function visibleRows() {
    return items.filter((it) => {
      if (filter === 'all') return true;
      if (filter === 'high') return it.severity === 'high';
      return it.kind === filter;
    });
  }

  function updateSelected() {
    const box = $('audit-list');
    const checked = box ? box.querySelectorAll('input[type=checkbox]:checked').length : 0;
    const el = $('audit-selected');
    if (el) el.textContent = `已选 ${checked} 项`;
  }

  function render() {
    const box = $('audit-list');
    const sum = $('audit-summary');
    if (sum) {
      sum.innerHTML = `
        <div class="audit-chip"><span>差异总数</span><b>${esc(summary.total ?? 0)}</b></div>
        <div class="audit-chip high"><span>高危</span><b>${esc(summary.high ?? 0)}</b></div>
        <div class="audit-chip medium"><span>未规划在线</span><b>${esc(summary.unplanned_online ?? 0)}</b></div>
        <div class="audit-chip low"><span>已规划未在线</span><b>${esc(summary.planned_offline ?? 0)}</b></div>
        <div class="audit-chip high"><span>绑定不符/冲突</span><b>${esc((summary.mac_mismatch ?? 0) + (summary.mac_conflict ?? 0))}</b></div>`;
    }
    if (!box) return;
    const rows = visibleRows();
    if (!rows.length) {
      box.innerHTML = '<div class="audit-empty">当前筛选下无规划差异，设备与静态规划一致。</div>';
      updateSelected();
      return;
    }
    box.innerHTML = rows.map((it) => `
      <div class="audit-row sev-${esc(it.severity)}">
        <input type="checkbox" data-ip="${esc(it.ip)}" aria-label="选择 ${esc(it.ip)}">
        <div class="audit-row-main">
          <div class="audit-row-head">
            <b class="mono">${esc(it.ip)}</b>
            <span class="audit-kind">${esc(KIND_TEXT[it.kind] || it.kind)}</span>
            <span class="plan-tag plan-${esc(it.plan_status)}">${esc(STATUS_TEXT[it.plan_status] || it.plan_status)}</span>
            ${it.label_note ? `<b class="label-name">${esc(it.label_note)}</b>` : ''}
          </div>
          <div class="audit-row-reason">${esc(it.reason)}</div>
          <div class="audit-row-mac">
            ${it.label_mac ? `<span>绑定 ${esc(it.label_mac)}</span>` : ''}
            ${it.observed_mac ? `<span>实测 ${esc(it.observed_mac)}</span>` : ''}
            <span>${it.online ? '当前在线' : '当前离线'}</span>
          </div>
        </div>
        <button type="button" class="btn" data-edit-ip="${esc(it.ip)}">编辑</button>
      </div>`).join('');
    updateSelected();
  }

  async function load() {
    try {
      const res = await fetch('/api/audit', { cache: 'no-store' });
      if (!res.ok) {
        notify(`读取规划审计失败（HTTP ${res.status}）`, true);
        return;
      }
      const data = await res.json();
      items = data.items || [];
      summary = data.summary || {};
      render();
    } catch (err) {
      console.error('读取规划审计失败:', err);
      notify(`读取规划审计失败: ${err.message}`, true);
    }
  }

  function close(force = false) {
    const overlay = $('audit-overlay');
    if (!overlay || overlay.hidden) return;
    if (!force) {
      // 勾选草稿提示：避免误关丢失已勾选项
      const checked = overlay.querySelectorAll('input[type=checkbox]:checked').length;
      if (checked > 0 && !window.confirm('已勾选的差异项尚未处理，确定关闭吗？')) return;
    }
    overlay.hidden = true;
    $('audit-msg').textContent = '';
    document.body.style.overflow = savedOverflow;
    if (lastFocused?.isConnected) lastFocused.focus();
    lastFocused = null;
  }

  async function open() {
    mount();
    const overlay = $('audit-overlay');
    if (!overlay.hidden) { await load(); return; }
    lastFocused = document.activeElement;
    savedOverflow = document.body.style.overflow;
    overlay.hidden = false;
    document.body.style.overflow = 'hidden';
    await load();
    $('audit-close').focus();
  }

  window.AuditUI = {
    init(callback) { onChange = callback; mount(); },
    open, close, load,
  };
})();
