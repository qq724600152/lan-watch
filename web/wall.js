(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
  const num = (v, f = 0) => Number.isFinite(Number(v)) ? Number(v) : f;

  let occupancy = null;
  let snapshot = null;
  let domain = 'all';
  let rangeMinutes = 1440;
  let bucketSecs = 1800;
  let compareMode = 'prev';
  let cellSize = 86;
  let showChange = true;
  let onlyChange = false;
  let cursor = 0;
  let playing = false;
  let playTimer = null;
  let follow = true;
  let refreshTimer = null;
  let reqSeq = 0;
  let gridKey = '';
  const slotEls = new Map();
  const rowMap = new Map();
  const usageCache = new Map();
  const trendCanvas = $('trend-canvas');
  const trendCtx = trendCanvas.getContext('2d');

  function fmtTime(ts) {
    if (!ts) return '--:--';
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}`;
  }
  function fmtFull(ts) {
    if (!ts) return '--';
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }
  function fmtAgo(fromTs, toTs) {
    const diff = Math.max(0, num(toTs) - num(fromTs));
    if (diff < 60_000) return '刚刚';
    const m = Math.floor(diff / 60_000);
    if (m < 60) return `${m}m前`;
    const h = Math.floor(m / 60);
    if (h < 48) return `${h}h前`;
    return `${Math.floor(h / 24)}d前`;
  }
  function ipKey(ip) {
    const p = String(ip || '').split('.');
    return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x))
      ? p.map((x) => String(Number(x)).padStart(3, '0')).join('.')
      : String(ip || '');
  }
  // 0→1（首次出现/上线）、1→0（离线/消失）、1↔2 均计为变动；0→0 不算。
  function isChange(prev, cur) {
    return cur !== prev && (cur !== 0 || prev !== 0);
  }
  function countChanges(cells) {
    let n = 0;
    for (let i = 1; i < cells.length; i++) {
      if (isChange(cells[i - 1], cells[i])) n++;
    }
    return n;
  }
  function lastChangeIndex(cells, upTo) {
    for (let i = Math.min(upTo, cells.length - 1); i >= 1; i--) {
      if (isChange(cells[i - 1], cells[i])) return i;
    }
    return -1;
  }
  function occupancyRate(row) {
    return row?.known_buckets ? (row.online_buckets / row.known_buckets) * 100 : 0;
  }

  function buildGrid() {
    const groupsEl = $('wall-groups');
    const domains = (snapshot?.domains || []).filter((d) => domain === 'all' || d.name === domain);
    const key = `${domains.map((d) => d.name).join('|')}|${cellSize}`;
    if (key === gridKey) return;
    gridKey = key;
    slotEls.clear();
    groupsEl.replaceChildren();
    if (!domains.length) {
      groupsEl.innerHTML = '<div class="wall-empty">尚未配置扫描网段，请先在「参数设置」填写 CIDR。</div>';
      return;
    }
    for (const d of domains) {
      const section = document.createElement('div');
      section.className = 'wall-group';
      const head = document.createElement('div');
      head.className = 'wall-group-head';
      const name = document.createElement('span');
      name.textContent = d.name;
      const sub = document.createElement('span');
      sub.className = 'sub';
      sub.textContent = `${(d.slots || []).length} 个 IP · 在线 ${d.stats?.online ?? 0} / 离线 ${d.stats?.offline ?? 0}`;
      head.append(name, sub);
      const cells = document.createElement('div');
      cells.className = 'wall-cells';
      cells.style.setProperty('--cell', `${cellSize}px`);
      for (const slot of d.slots || []) {
        const el = document.createElement('div');
        el.className = 'wall-slot unknown';
        el.dataset.ip = slot.ip;
        el.dataset.domain = d.name;
        el.innerHTML = `<div class="ip mono">${esc(slot.ip.split('.').pop())}</div>` +
          `<div class="host"></div><div class="meta"><span class="when"></span><span class="flags"></span></div>`;
        cells.appendChild(el);
        slotEls.set(`${d.name}\0${slot.ip}`, { el, ip: slot.ip, domain: d.name, slot, sig: '' });
      }
      section.append(head, cells);
      groupsEl.appendChild(section);
    }
    // 同步当前域数据到各格子（槽位来自最新快照，历史状态来自 occupancy）
    updateGrid(false);
  }

  function updateGrid(flash) {
    const buckets = occupancy?.buckets || [];
    const toTs = buckets[cursor] || Date.now();
    const changes = [];
    for (const entry of slotEls.values()) {
      const row = rowMap.get(entry.ip);
      const cells = row?.cells || [];
      const lastBucket = Math.max(0, (occupancy?.buckets?.length || 1) - 1);
      let v = cells[cursor] ?? 0;
      // occupancy.cells 的 0=未采集：最新时间片用当前快照补全「已发现但离线」，
      // 否则这些设备会被误画成灰色未发现。
      if (v === 0 && cursor === lastBucket && entry.slot.discovered) {
        v = entry.slot.online ? 1 : 2;
      }
      const prev = cursor > 0 ? (cells[cursor - 1] ?? 0) : 0;
      const baseIdx = compareMode === 'start' ? 0 : cursor - 1;
      let base = compareMode !== 'none' && baseIdx >= 0 ? (cells[baseIdx] ?? 0) : 0;
      if (base === 0 && baseIdx === lastBucket && entry.slot.discovered) {
        base = entry.slot.online ? 1 : 2;
      }
      const justOn = v === 1 && prev !== 1;
      const justOff = v === 2 && prev === 1;
      const diffUp = compareMode !== 'none' && v === 1 && base !== 1;
      const diffDown = compareMode !== 'none' && v === 2 && base === 1;
      const macChanged = !!entry.slot.recent_mac_change;
      const recentOff = !!entry.slot.recent_offline;
      const changeIdx = lastChangeIndex(cells, cursor);
      const when = changeIdx >= 0 ? fmtAgo(buckets[changeIdx], toTs) : '';
      const state = v === 1 ? 'on' : v === 2 ? 'off' : 'unknown';
      const quiet = onlyChange && !justOn && !justOff && !diffUp && !diffDown;
      const sig = [state, justOn, justOff, diffUp, diffDown, macChanged, recentOff,
        showChange ? when : '', entry.slot.hostname || '', quiet].join('|');
      if (entry.sig !== sig) {
        entry.sig = sig;
        const el = entry.el;
        el.className = `wall-slot ${state}${quiet ? ' quiet' : ''}${diffUp ? ' diff-up' : ''}${diffDown ? ' diff-down' : ''}`;
        el.querySelector('.host').textContent = entry.slot.hostname || (entry.slot.mac ? entry.slot.mac : '');
        el.querySelector('.when').textContent = showChange ? (when ? `变动 ${when}` : '') : '';
        const flags = [];
        if (justOn) flags.push('<span class="flag on">↑上线</span>');
        if (justOff) flags.push('<span class="flag off">↓掉线</span>');
        if (macChanged) flags.push('<span class="flag mac">MAC变</span>');
        if (recentOff && !justOff) flags.push('<span class="flag recent-off">刚离线</span>');
        if (!justOn && !justOff && diffUp) flags.push('<span class="flag diff-up">较基准↑</span>');
        if (!justOn && !justOff && diffDown) flags.push('<span class="flag diff-down">较基准↓</span>');
        el.querySelector('.flags').innerHTML = flags.join('');
      }
      if (flash && (justOn || justOff)) {
        const cls = justOn ? 'flash-on' : 'flash-off';
        const el = entry.el;
        el.classList.remove('flash-on', 'flash-off');
        void el.offsetWidth;
        el.classList.add(cls);
      }
      if (justOn || justOff) changes.push({ ip: entry.ip, kind: justOn ? 'on' : 'off', ts: toTs });
    }
    renderTicker(changes);
  }

  function renderTicker(changes) {
    const box = $('change-ticker');
    const label = compareMode === 'start' ? '区间起点' : '上一时间片';
    const parts = [`<span class="tick">时间片 ${esc(fmtFull(occupancy?.buckets?.[cursor]))}</span>`];
    for (const c of changes.slice(0, 8)) {
      parts.push(`<span class="tick ${c.kind}"><b class="mono">${esc(c.ip)}</b> ${c.kind === 'on' ? '↑ 上线' : '↓ 掉线'}</span>`);
    }
    if (changes.length > 8) parts.push(`<span class="tick">…另有 ${changes.length - 8} 台</span>`);
    if (!changes.length) parts.push(`<span class="tick">本时间片无状态变化 · 对比基准：${label}</span>`);
    box.innerHTML = parts.join('');
  }

  function renderTrend() {
    const rect = trendCanvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(100, Math.floor(rect.width));
    const h = Math.max(40, Math.floor(rect.height));
    if (trendCanvas.width !== Math.floor(w * dpr) || trendCanvas.height !== Math.floor(h * dpr)) {
      trendCanvas.width = Math.floor(w * dpr);
      trendCanvas.height = Math.floor(h * dpr);
    }
    trendCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    trendCtx.clearRect(0, 0, w, h);
    trendCtx.fillStyle = '#0d1424';
    trendCtx.fillRect(0, 0, w, h);
    const data = occupancy?.bucket_online || [];
    const ups = occupancy?.bucket_up || [];
    const downs = occupancy?.bucket_down || [];
    if (!data.length) return;
    const max = Math.max(1, ...data);
    const maxChange = Math.max(1, ...ups, ...downs);
    const pad = 8;
    const sx = (i) => pad + (i / Math.max(1, data.length - 1)) * (w - pad * 2);
    const sy = (v) => h - pad - 18 - (v / max) * (h - pad * 2 - 18);
    // 上下线变化柱（底部）
    const bw = Math.max(1.5, (w - pad * 2) / data.length * .55);
    for (let i = 0; i < data.length; i++) {
      const x = sx(i);
      if (ups[i]) {
        trendCtx.fillStyle = 'rgba(47,224,166,.75)';
        trendCtx.fillRect(x - bw / 2, h - pad - (ups[i] / maxChange) * 14, bw, (ups[i] / maxChange) * 14);
      }
      if (downs[i]) {
        trendCtx.fillStyle = 'rgba(255,107,122,.75)';
        trendCtx.fillRect(x + bw / 2, h - pad - (downs[i] / maxChange) * 14, bw, (downs[i] / maxChange) * 14);
      }
    }
    trendCtx.fillStyle = 'rgba(64,201,255,.16)';
    trendCtx.beginPath();
    trendCtx.moveTo(sx(0), h - pad - 16);
    data.forEach((v, i) => trendCtx.lineTo(sx(i), sy(v)));
    trendCtx.lineTo(sx(data.length - 1), h - pad - 16);
    trendCtx.closePath(); trendCtx.fill();
    trendCtx.strokeStyle = '#40c9ff';
    trendCtx.lineWidth = 2;
    trendCtx.beginPath();
    data.forEach((v, i) => i ? trendCtx.lineTo(sx(i), sy(v)) : trendCtx.moveTo(sx(i), sy(v)));
    trendCtx.stroke();
    const cx = sx(cursor);
    trendCtx.strokeStyle = '#ffbe5c';
    trendCtx.lineWidth = 1.5;
    trendCtx.beginPath(); trendCtx.moveTo(cx, 0); trendCtx.lineTo(cx, h); trendCtx.stroke();
    trendCtx.fillStyle = '#ffbe5c';
    trendCtx.beginPath(); trendCtx.arc(cx, sy(data[cursor] || 0), 4, 0, Math.PI * 2); trendCtx.fill();
    $('t-cursor-label').textContent = fmtFull(occupancy.buckets?.[cursor]);
    const totalChanges = ups.reduce((a, b) => a + b, 0) + downs.reduce((a, b) => a + b, 0);
    $('t-change-summary').textContent = `本片 ↑${ups[cursor] ?? 0} ↓${downs[cursor] ?? 0} · 区间共 ${totalChanges} 次状态变化`;
  }

  function updateKpis() {
    const o = occupancy;
    if (!o) return;
    // KPI 与可见格子严格一致：0=未采集始终显示灰，已发现离线显示红。
    let on = 0, off = 0, unknown = 0;
    for (const entry of slotEls.values()) {
      const cls = entry.el.className;
      if (cls.includes('wall-slot on')) on++;
      else if (cls.includes('wall-slot off')) off++;
      else unknown++;
    }
    const total = slotEls.size || o.summary?.ip_count || 0;
    const ups = o.bucket_up || [], downs = o.bucket_down || [];
    let diff = 0;
    const baseIdx = compareMode === 'start' ? 0 : cursor - 1;
    if (compareMode !== 'none' && baseIdx >= 0) {
      for (const row of o.rows || []) {
        const v = row.cells?.[cursor] ?? 0;
        const b = row.cells?.[baseIdx] ?? 0;
        if (v !== 0 && v !== b) diff++;
      }
    }
    const volatile = (o.rows || []).filter((r) => countChanges(r.cells || []) > 0).length;
    const macChanged = [...slotEls.values()].filter((e) => e.slot.recent_mac_change).length;
    $('k-cursor').textContent = fmtFull(o.buckets?.[cursor]);
    $('k-context').textContent = `第 ${cursor + 1} / ${o.buckets.length} 片 · ${bucketSecs / 60} 分钟`;
    $('k-online').textContent = on;
    $('k-offline').textContent = off;
    $('k-total').textContent = `共 ${total} 个 IP（未发现 ${unknown}）· 可用率 ${total ? ((on / total) * 100).toFixed(1) : '0.0'}%`;
    $('k-up').textContent = num(ups[cursor]);
    $('k-down').textContent = num(downs[cursor]);
    $('k-cum').textContent = `区间累计 ↑${ups.reduce((a, b) => a + b, 0)} ↓${downs.reduce((a, b) => a + b, 0)}`;
    $('k-diff').textContent = compareMode === 'none' ? '--' : `${diff} 个 IP`;
    $('k-diff-label').textContent = compareMode === 'start' ? '与区间起点相比' : compareMode === 'prev' ? '与上一时间片相比' : '未启用对比';
    $('k-volatile').textContent = volatile;
    $('k-mac').textContent = macChanged;
    $('k-span').textContent = `${(o.buckets || []).length} 个时间片`;
    $('wall-sub').textContent = `${o.subnet} · 最近 ${rangeMinutes >= 1440 ? rangeMinutes / 1440 + ' 天' : rangeMinutes + ' 分钟'} · ${bucketSecs / 60} 分钟时间片`;
    $('axis-from').textContent = fmtFull(o.buckets?.[0]);
    $('axis-mid').textContent = fmtFull(o.buckets?.[Math.floor(cursor / 2)]);
    $('axis-to').textContent = fmtFull(o.buckets?.[o.buckets.length - 1]);
    $('time-slider').max = String(Math.max(0, o.buckets.length - 1));
    $('time-slider').value = String(cursor);
  }
  function renderAll(flash = false) {
    if (!occupancy) return;
    rowMap.clear();
    for (const row of occupancy.rows || []) rowMap.set(row.ip, row);
    buildGrid();
    updateGrid(flash);
    renderTrend();
    updateKpis();
  }
  function setCursor(value, pause = true) {
    const max = Math.max(0, (occupancy?.buckets?.length || 1) - 1);
    cursor = Math.max(0, Math.min(max, value));
    if (pause && playing) stopPlay();
    if (pause && follow) setFollow(false);
    updateGrid(true);
    renderTrend();
    updateKpis();
  }
  function setFollow(on) {
    follow = on;
    $('wall-follow').classList.toggle('active', on);
    $('wall-live').classList.toggle('paused', !on && !playing);
    $('wall-live-text').textContent = on ? '跟随当前' : playing ? '轮播中' : '已定格';
    clearInterval(refreshTimer);
    if (on) refreshTimer = setInterval(() => { if (!playing) fetchData(); }, 30_000);
  }
  function stopPlay() {
    playing = false;
    clearInterval(playTimer);
    playTimer = null;
    $('btn-play').textContent = '▶ 轮播';
    $('wall-live').classList.remove('paused');
    $('wall-live-text').textContent = follow ? '跟随当前' : '已定格';
  }
  function startPlay() {
    if (!occupancy?.buckets?.length) return;
    if (cursor >= occupancy.buckets.length - 1) cursor = 0;
    playing = true;
    setFollow(false);
    $('btn-play').textContent = '⏸ 暂停';
    $('wall-live').classList.add('paused');
    $('wall-live-text').textContent = '轮播中';
    const speed = num($('play-speed').value, 400);
    clearInterval(playTimer);
    playTimer = setInterval(() => {
      if (cursor >= occupancy.buckets.length - 1) { stopPlay(); return; }
      cursor++;
      updateGrid(true);
      renderTrend();
      updateKpis();
    }, speed);
  }
  function jumpChange(dir) {
    const up = occupancy?.bucket_up || [], down = occupancy?.bucket_down || [];
    const n = up.length;
    if (!n) return;
    for (let step = 1; step <= n; step++) {
      const i = (cursor + dir * step + n * 2) % n;
      if ((up[i] || 0) + (down[i] || 0) > 0) { setCursor(i); return; }
    }
  }
  async function fetchData() {
    const seq = ++reqSeq;
    $('wall-live').classList.remove('offline');
    const params = new URLSearchParams({ minutes: String(rangeMinutes), bucket: String(bucketSecs) });
    if (domain !== 'all') params.set('subnet', domain);
    try {
      const res = await fetch(`/api/occupancy?${params}`, { cache: 'no-store' });
      if (res.status === 401) { showAuth(); return; }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (seq !== reqSeq) return;
      occupancy = data;
      if (follow) cursor = Math.max(0, (data.buckets?.length || 1) - 1);
      cursor = Math.min(cursor, Math.max(0, (data.buckets?.length || 1) - 1));
      renderAll(false);
    } catch (err) {
      console.error('获取大屏占用变化失败:', err);
      $('wall-live').classList.add('offline');
      $('wall-live-text').textContent = '数据加载失败';
    }
  }
  async function fetchSnapshot() {
    try {
      const res = await fetch('/api/snapshot', { cache: 'no-store' });
      if (!res.ok) return;
      snapshot = await res.json();
      const select = $('wall-domain');
      const names = ['all', ...(snapshot.domains || []).map((d) => d.name)];
      if (names.join('\0') !== select.dataset.key) {
        select.dataset.key = names.join('\0');
        select.replaceChildren(...names.map((v) => new Option(v === 'all' ? '全部域' : v, v)));
        select.value = domain;
      }
      gridKey = '';
      renderAll(false);
    } catch (err) { console.error('获取域与槽位信息失败:', err); }
  }
  async function fetchUsage(ip) {
    if (usageCache.has(ip)) return usageCache.get(ip);
    try {
      const res = await fetch(`/api/devices/${encodeURIComponent(ip)}/usage?limit=60`, { cache: 'no-store' });
      const data = res.ok ? await res.json() : { usage: [] };
      usageCache.set(ip, data.usage || []);
      return usageCache.get(ip);
    } catch (_) {
      usageCache.set(ip, []);
      return [];
    }
  }
  function showAuth() {
    stopPlay();
    clearInterval(refreshTimer);
    $('auth-wall').hidden = false;
  }

  function showTooltip(event, entry) {
    const tip = $('wall-tooltip');
    const row = rowMap.get(entry.ip);
    const cells = row?.cells || [];
    const v = cells[cursor] ?? 0;
    const state = v === 1 ? '<span style="color:var(--green)">在线</span>'
      : v === 2 ? '<span style="color:var(--red)">离线</span>' : '未发现';
    const idx = lastChangeIndex(cells, cursor);
    const changeAt = idx >= 0 ? fmtFull(occupancy?.buckets?.[idx]) : '所选区间内无变化';
    let html = `<h4 class="mono">${esc(entry.ip)} <span style="color:var(--muted);font-size:11px">${esc(entry.domain)}</span></h4>` +
      `<div class="row"><span>当前时间片状态</span><b>${state}（${esc(fmtFull(occupancy?.buckets?.[cursor]))}）</b></div>` +
      `<div class="row"><span>最近变动时间</span><b>${esc(changeAt)}</b></div>` +
      `<div class="row"><span>区间波动次数 / 在线率</span><b>${countChanges(cells)} 次 / ${occupancyRate(row).toFixed(1)}%</b></div>` +
      (entry.slot.mac ? `<div class="row"><span>MAC</span><b class="mono">${esc(entry.slot.mac)}</b></div>` : '') +
      (entry.slot.hostname ? `<div class="row"><span>主机名</span><b>${esc(entry.slot.hostname)}</b></div>` : '') +
      (entry.slot.recent_mac_change ? '<div class="row"><span>48h MAC/设备变化</span><b style="color:var(--violet)">是</b></div>' : '') +
      (entry.slot.recent_offline ? '<div class="row"><span>刚离线标记</span><b style="color:var(--amber)">30 分钟内</b></div>' : '');
    tip.innerHTML = html;
    tip.hidden = false;
    const left = Math.min(event.clientX + 14, window.innerWidth - tip.offsetWidth - 12);
    const top = Math.min(event.clientY + 14, window.innerHeight - tip.offsetHeight - 12);
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${Math.max(8, top)}px`;
    // 懒加载 MAC 变化明细，追加到悬浮卡片
    fetchUsage(entry.ip).then((usage) => {
      if (tip.hidden || tip.dataset.ip !== entry.ip) return;
      const changes = [];
      for (let i = 1; i < usage.length; i++) {
        if (usage[i].mac && usage[i - 1].mac && usage[i].mac !== usage[i - 1].mac) {
          changes.push(`${fmtFull(usage[i].start_ts)} ${usage[i - 1].mac}→${usage[i].mac}`);
        }
      }
      if (changes.length) {
        const div = document.createElement('div');
        div.className = 'row';
        div.style.marginTop = '4px';
        div.innerHTML = `<span>MAC 变更明细</span><b style="color:var(--violet);max-width:220px;text-align:right">${esc(changes.slice(-3).join('；'))}</b>`;
        tip.appendChild(div);
      }
    });
  }

  function bindEvents() {
    $('range-chips').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-minutes]');
      if (!btn) return;
      document.querySelectorAll('#range-chips button').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      rangeMinutes = Number(btn.dataset.minutes);
      fetchData();
    });
    $('bucket-chips').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-bucket]');
      if (!btn) return;
      document.querySelectorAll('#bucket-chips button').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      bucketSecs = Number(btn.dataset.bucket);
      fetchData();
    });
    $('wall-domain').addEventListener('change', (e) => {
      domain = e.target.value;
      gridKey = '';
      fetchData();
      fetchSnapshot();
    });
    $('compare-mode').addEventListener('change', (e) => { compareMode = e.target.value; renderAll(false); });
    $('cell-size').addEventListener('change', (e) => { cellSize = Number(e.target.value); gridKey = ''; renderAll(false); });
    $('show-change').addEventListener('change', (e) => { showChange = e.target.checked; renderAll(false); });
    $('only-change').addEventListener('change', (e) => { onlyChange = e.target.checked; renderAll(false); });
    $('wall-refresh').addEventListener('click', () => { fetchData(); fetchSnapshot(); });
    $('wall-follow').addEventListener('click', () => { setFollow(true); stopPlay(); fetchData(); });
    $('btn-play').addEventListener('click', () => playing ? stopPlay() : startPlay());
    $('btn-next-change').addEventListener('click', () => jumpChange(1));
    $('btn-prev-change').addEventListener('click', () => jumpChange(-1));
    $('play-speed').addEventListener('change', () => { if (playing) startPlay(); });
    $('time-slider').addEventListener('input', (e) => setCursor(Number(e.target.value)));
    $('wall-fullscreen').addEventListener('click', () => {
      if (document.fullscreenElement) document.exitFullscreen();
      else document.documentElement.requestFullscreen?.();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'f' && !e.repeat && !['INPUT', 'SELECT'].includes(document.activeElement?.tagName)) {
        if (document.fullscreenElement) document.exitFullscreen();
        else document.documentElement.requestFullscreen?.();
      }
      if (e.key === 'ArrowRight') setCursor(cursor + 1);
      if (e.key === 'ArrowLeft') setCursor(cursor - 1);
      if (e.key === ' ') { e.preventDefault(); playing ? stopPlay() : startPlay(); }
    });
    $('wall-groups').addEventListener('mouseover', (e) => {
      const cell = e.target.closest('.wall-slot');
      if (!cell) return;
      const entry = slotEls.get(`${cell.dataset.domain || entryDomain(cell)}\0${cell.dataset.ip}`)
        || [...slotEls.values()].find((s) => s.ip === cell.dataset.ip);
      if (!entry) return;
      $('wall-tooltip').dataset.ip = entry.ip;
      showTooltip(e, entry);
    });
    $('wall-groups').addEventListener('mousemove', (e) => {
      if (!$('wall-tooltip').hidden) {
        const tip = $('wall-tooltip');
        const left = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 12);
        const top = Math.min(e.clientY + 14, window.innerHeight - tip.offsetHeight - 12);
        tip.style.left = `${Math.max(8, left)}px`;
        tip.style.top = `${Math.max(8, top)}px`;
      }
    });
    $('wall-groups').addEventListener('mouseleave', () => { $('wall-tooltip').hidden = true; });
    window.addEventListener('scroll', () => { $('wall-tooltip').hidden = true; }, true);
    window.addEventListener('resize', renderTrend);
  }
  function entryDomain(cell) {
    const section = cell.closest('.wall-group');
    return section?.querySelector('.wall-group-head span')?.textContent || '';
  }

  async function init() {
    bindEvents();
    try {
      const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
      const status = await res.json();
      if (status.needs_setup || !status.authenticated) { showAuth(); return; }
    } catch (_) {
      showAuth();
      return;
    }
    setFollow(true);
    await Promise.all([fetchSnapshot(), fetchData()]);
    renderAll(false);
  }
  init();
})();
