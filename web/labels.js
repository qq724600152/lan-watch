(() => {
  'use strict';
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);

  let items = [];
  let onChange = null;
  let mounted = false;
  let dirty = false;
  let savedOverflow = '';
  let lastFocused = null;

  const $ = (id) => document.getElementById(id);

  function markDirty(flag) {
    dirty = flag;
    const badge = $('labels-dirty');
    if (badge) badge.hidden = !flag;
  }

  function notify(message, isError = false) {
    const msg = $('labels-msg');
    if (msg) {
      msg.textContent = message;
      msg.style.color = isError ? 'var(--red)' : 'var(--green)';
    }
    if (typeof window.showToast === 'function') window.showToast(message);
  }

  function mount() {
    if (mounted) return;
    mounted = true;
    const overlay = document.createElement('div');
    overlay.className = 'overlay';
    overlay.id = 'labels-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-labelledby', 'labels-title');
    overlay.hidden = true;
    overlay.innerHTML = `
      <div class="drawer">
        <div class="drawer-head">
          <h2 id="labels-title">IP / MAC / 备注（名字） <span class="dirty-badge" id="labels-dirty" hidden>未保存修改</span></h2>
          <button class="icon-btn" id="labels-close" type="button" aria-label="关闭">✕</button>
        </div>
        <p class="drawer-desc">为指定 IP 配置静态 MAC、名字备注与规划状态。有备注时优先显示备注；绑定不符、同 MAC 多 IP 冲突或禁用/保留 IP 在线时，对应格子橙红闪烁并提示原因。</p>
        <form id="labels-form">
          <div class="form-row">
            <label>IP<input type="text" id="labels-ip" placeholder="192.168.1.10" required></label>
            <label>MAC（可选）<input type="text" id="labels-mac" placeholder="AA:BB:CC:DD:EE:FF"></label>
          </div>
          <div class="form-row">
            <label>备注 / 名字<input type="text" id="labels-note" maxlength="64" placeholder="前台电脑"></label>
            <label>规划状态<select id="labels-status">
              <option value="assigned">已分配（应在线）</option>
              <option value="reserved">保留（不应在线）</option>
              <option value="disabled">禁用（在线即违规）</option>
            </select></label>
          </div>
          <div class="form-row">
            <button type="submit" class="btn btn-primary" id="labels-save">保存规划</button>
            <button type="button" class="btn" id="labels-clear">清空表单</button>
          </div>
        </form>
        <div id="labels-list" class="label-list"></div>
        <p class="form-msg" id="labels-msg"></p>
      </div>`;
    document.body.appendChild(overlay);

    $('labels-form').addEventListener('input', () => markDirty(true));
    $('labels-form').addEventListener('change', () => markDirty(true));
    $('labels-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const payload = {
        ip: $('labels-ip').value.trim(),
        mac: $('labels-mac').value.trim(),
        note: $('labels-note').value.trim(),
        status: $('labels-status').value,
      };
      try {
        const res = await fetch('/api/labels', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const result = await res.json();
        if (!res.ok) throw new Error(result.error || '保存失败');
        markDirty(false);
        notify(result.message || '已保存');
        clearForm();
        await load();
        if (onChange) onChange();
      } catch (err) {
        notify(err.message, true);
      }
    });
    $('labels-clear').addEventListener('click', () => { clearForm(); markDirty(false); });
    $('labels-close').addEventListener('click', close);
    overlay.addEventListener('click', (event) => { if (event.target === overlay) close(); });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !overlay.hidden && !event.defaultPrevented) {
        event.preventDefault();
        close();
      }
    });
    $('labels-list').addEventListener('click', async (event) => {
      const del = event.target.closest('button[data-del-ip]');
      if (del) {
        try {
          const res = await fetch(`/api/labels/${encodeURIComponent(del.dataset.delIp)}`, {
            method: 'DELETE',
          });
          const result = await res.json();
          if (!res.ok) throw new Error(result.error || '删除失败');
          notify(result.message || '已删除');
          await load();
          if (onChange) onChange();
        } catch (err) { notify(err.message, true); }
        return;
      }
      const edit = event.target.closest('button[data-edit-ip]');
      if (edit) {
        const item = items.find((row) => row.ip === edit.dataset.editIp);
        if (item && !confirmDiscard()) return;
        if (item) fillForm(item);
      }
    });
    const btn = $('btn-labels');
    if (btn) btn.addEventListener('click', () => open());
  }

  const STATUS_TEXT = { assigned: '已分配', reserved: '保留', disabled: '禁用', unplanned: '未规划' };

  function clearForm() {
    $('labels-ip').value = '';
    $('labels-mac').value = '';
    $('labels-note').value = '';
    $('labels-status').value = 'assigned';
  }

  function fillForm(item) {
    $('labels-ip').value = item.ip || '';
    $('labels-mac').value = item.mac || '';
    $('labels-note').value = item.note || '';
    $('labels-status').value = STATUS_TEXT[item.status] ? item.status : 'assigned';
    markDirty(false);
    $('labels-note').focus();
  }

  function renderList() {
    const box = $('labels-list');
    if (!box) return;
    if (!items.length) {
      box.innerHTML = '<div class="label-empty">尚未配置 IP / MAC / 备注，可在上方添加，或直接点击任意 IP 格子快速添加。</div>';
      return;
    }
    box.innerHTML = items.map((item) => `
      <div class="label-item${item.warning ? ' mismatch' : ''}">
        <div class="label-info">
          <div><b class="mono">${esc(item.ip)}</b>
            <span class="plan-tag plan-${esc(item.status || 'assigned')}">${esc(STATUS_TEXT[item.status] || '已分配')}</span>
            ${item.note ? `<b class="label-name">${esc(item.note)}</b>` : ''}
            ${item.mac ? `<span class="label-mac">绑定 ${esc(item.mac)}</span>` : ''}</div>
          ${item.observed_mac && item.observed_mac !== item.mac
            ? `<div class="label-mac">实际 ${esc(item.observed_mac)}</div>` : ''}
          ${item.warning ? `<div class="label-warning">⚠ ${esc(item.warning)}</div>` : ''}
        </div>
        <div class="label-actions">
          <button type="button" class="btn" data-edit-ip="${esc(item.ip)}">编辑</button>
          <button type="button" class="btn" data-del-ip="${esc(item.ip)}">删除</button>
        </div>
      </div>`).join('');
  }

  async function load() {
    try {
      const res = await fetch('/api/labels', { cache: 'no-store' });
      if (!res.ok) return;
      const data = await res.json();
      items = data.items || [];
      renderList();
    } catch (err) { console.error('读取 IP 备注失败:', err); }
  }

  function confirmDiscard() {
    return !dirty || window.confirm('IP 备注存在未保存的修改，确定放弃并切换吗？');
  }

  function close(force = false) {
    const overlay = $('labels-overlay');
    if (!overlay || overlay.hidden) return;
    if (!force && !confirmDiscard()) return;
    overlay.hidden = true;
    markDirty(false);
    $('labels-msg').textContent = '';
    document.body.style.overflow = savedOverflow;
    if (lastFocused?.isConnected) lastFocused.focus();
    lastFocused = null;
  }

  async function open(ip) {
    mount();
    const overlay = $('labels-overlay');
    if (!overlay.hidden && !confirmDiscard()) return;
    lastFocused = document.activeElement;
    savedOverflow = document.body.style.overflow;
    overlay.hidden = false;
    document.body.style.overflow = 'hidden';
    await load();
    if (ip) {
      const item = items.find((row) => row.ip === ip);
      fillForm(item || { ip, mac: '', note: '' });
    } else {
      clearForm();
      markDirty(false);
    }
    $('labels-ip').focus();
  }

  window.LabelsUI = {
    init(callback) { onChange = callback; mount(); },
    open,
    close,
    reload: load,
  };
})();
