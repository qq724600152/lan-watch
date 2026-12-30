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
  let cellSize = 0; // 0 = 自适应：按视口与槽位数动态计算格子尺寸
  let showChange = true;
  let onlyChange = false;
  let cursor = 0;
  let playing = false;
  let playTimer = null;
  let follow = true;
  let refreshTimer = null;
  let reqSeq = 0;
  let snapSeq = 0;
  let gridKey = '';
  let fullscreenMode = 'live'; // 网格独立全屏：live=动态实时滚动，play=自动递增轮播
  let playWindow = 'live'; // 30 / 60 / 360 / live
  let scrollTimer = null;
  let liveScrollPaused = false;
  let pendingPlayAfterFetch = false;
  const slotEls = new Map();
  const rowMap = new Map();
  const usageCache = new Map();
  const usagePending = new Map();
  const changeCache = new Map();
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
  // 增量缓存每个 IP 到指定时间片的「最近变动下标 / 累计变动次数」，
  // 使轮播从 O(IP × 桶数) 降为每片 O(IP)。
  function rowChangeInfo(ip, cells, upTo) {
    const target = Math.min(upTo, cells.length - 1);
    if (target < 0) return { idx: -1, changes: 0 };
    const hit = changeCache.get(ip);
    if (hit && hit.cells === cells && hit.upTo === target) return hit;
    let idx = -1;
    let changes = 0;
    if (hit && hit.cells === cells && hit.upTo === target - 1) {
      idx = hit.idx;
      changes = hit.changes;
      if (isChange(cells[target - 1], cells[target])) {
        idx = target;
        changes++;
      }
    } else {
      for (let i = 1; i <= target; i++) {
        if (isChange(cells[i - 1], cells[i])) {
          idx = i;
          changes++;
        }
      }
    }
    const info = { cells, upTo: target, idx, changes };
    changeCache.set(ip, info);
    return info;
  }
  // 末桶统一由快照补全「已发现但未采集」的格子，保证格子、tooltip 与 KPI 口径一致。
  function resolveCell(entry, index) {
    const cells = rowMap.get(entry.ip)?.cells || [];
    const lastBucket = Math.max(0, (occupancy?.buckets?.length || 1) - 1);
    let v = cells[index] ?? 0;
    let patched = false;
    if (v === 0 && index === lastBucket && entry.slot.discovered) {
      v = entry.slot.online ? 1 : 2;
      patched = true;
    }
    return { v, patched, cells };
  }
  function occupancyRate(row) {
    return row?.known_buckets ? (row.online_buckets / row.known_buckets) * 100 : 0;
  }

  // 自适应铺满：依据网格容器可用宽高、槽位数与横竖屏计算列数及格子宽高；
  // 固定尺寸模式下按指定边长计算列数并居中，窗口缩放 / 独立全屏时自动重算。
  function wallGridLayout(domains) {
    const scroll = $('grid-scroll');
    const availW = Math.max(280, (scroll?.clientWidth || window.innerWidth - 48) - 8);
    // 取滚动可视区高度而非 wall-groups 内容高度，避免内容高度反馈导致格子越算越小。
    const availH = Math.max(180, (scroll?.clientHeight || Math.floor(window.innerHeight * 0.55)) - 36);
    const gap = availW < 600 ? 3 : 5;
    const maxCell = window.innerWidth < 600 ? 44 : 60;
    if (cellSize > 0) {
      const size = cellSize;
      const cols = Math.max(1, Math.floor((availW + gap) / (size + gap)));
      return { cols, gap, slotW: size, slotH: size, cell: size };
    }
    const maxSlots = Math.max(1, ...domains.map((d) => (d.slots || []).length));
    const cols = Math.max(6, Math.min(96, Math.round(Math.sqrt(maxSlots * availW / availH))));
    const rows = Math.ceil(maxSlots / cols);
    const slotW = Math.max(20, Math.min(maxCell, Math.floor((availW - (cols - 1) * gap) / cols)));
    const slotH = Math.max(20, Math.min(maxCell, Math.floor((availH - (rows - 1) * gap) / Math.max(1, rows))));
    return { cols, gap, slotW, slotH, cell: Math.min(slotW, slotH) };
  }

  function buildGrid() {
    const groupsEl = $('wall-groups');
    const domains = (snapshot?.domains || []).filter((d) => domain === 'all' || d.name === domain);
    const layout = wallGridLayout(domains);
    const size = layout.cell;
    // 键包含每个域的槽位 IP 列表与实际格子尺寸：设备或视口变化时重建 DOM，内容变化时只更新文本与状态。
    const key = `${domains.map((d) => `${d.name}:${(d.slots || []).map((s) => s.ip).join(',')}`).join('|')}|${layout.cols}|${layout.slotW}|${layout.slotH}|${layout.gap}`;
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
      cells.className = `wall-cells${size < 38 ? ' dense' : size < 54 ? ' compact' : ''}`;
      cells.style.setProperty('--cols', layout.cols);
      cells.style.setProperty('--slot-w', `${layout.slotW}px`);
      cells.style.setProperty('--slot-h', `${layout.slotH}px`);
      cells.style.setProperty('--cell', `${size}px`);
      cells.style.setProperty('--gap', `${layout.gap}px`);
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

  function syncSlots() {
    const domains = (snapshot?.domains || []).filter((d) => domain === 'all' || d.name === domain);
    for (const d of domains) {
      for (const slot of d.slots || []) {
        const entry = slotEls.get(`${d.name}\0${slot.ip}`);
        if (entry) entry.slot = slot;
      }
    }
  }

  function updateGrid(flash) {
    const buckets = occupancy?.buckets || [];
    const toTs = buckets[cursor] || Date.now();
    const changes = [];
    const flashes = [];
    for (const entry of slotEls.values()) {
      const cur = resolveCell(entry, cursor);
      const v = cur.v;
      const cells = cur.cells;
      // 首个时间片没有「上一片 / 基线」可用：以当前状态自身作参照，
      // 否则第 0 片会把所有在线格误报为「↑上线 / 较基准↑」并整屏闪烁
      // （与 KPI 的 bucket_up[0]、k-diff=0 口径保持一致，轮播回绕到起点时不再全屏脉冲）。
      const prev = cursor > 0 ? resolveCell(entry, cursor - 1).v : v;
      const baseIdx = compareMode === 'start' ? 0 : cursor - 1;
      const base = compareMode !== 'none' && baseIdx >= 0 ? resolveCell(entry, baseIdx).v : v;
      // 快照补全的状态并非 occupancy 记录的时间片翻转，不制造闪烁与快讯，
      // 以免与 bucket_up / bucket_down 和tooltip口径矛盾。
      const justOn = !cur.patched && v === 1 && prev !== 1;
      const justOff = !cur.patched && v === 2 && prev === 1;
      const diffUp = compareMode !== 'none' && v === 1 && base !== 1;
      const diffDown = compareMode !== 'none' && v === 2 && base === 1;
      const macChanged = !!entry.slot.recent_mac_change;
      const recentOff = !!entry.slot.recent_offline;
      const info = rowChangeInfo(entry.ip, cells, cursor);
      const when = info.idx >= 0 ? fmtAgo(buckets[info.idx], toTs) : '';
      const state = v === 1 ? 'on' : v === 2 ? 'off' : 'unknown';
      entry.state = state;
      const quiet = onlyChange && !justOn && !justOff && !diffUp && !diffDown;
      // 有备注时优先显示名字备注，不再显示 MAC；格子主体突出变化标记与备注。
      const host = entry.slot.note || entry.slot.hostname || entry.slot.mac || '';
      const mismatch = entry.slot.binding_warning || '';
      const sig = [state, justOn, justOff, diffUp, diffDown, macChanged, recentOff,
        showChange ? when : '', host, quiet, mismatch].join('|');
      if (entry.sig !== sig) {
        entry.sig = sig;
        const el = entry.el;
        el.className = `wall-slot ${state}${quiet ? ' quiet' : ''}${diffUp ? ' diff-up' : ''}${diffDown ? ' diff-down' : ''}${entry.slot.note ? ' has-note' : ''}${mismatch ? ' binding-mismatch' : ''}`;
        el.querySelector('.host').textContent = host;
        el.querySelector('.when').textContent = showChange ? (when ? `变动 ${when}` : '') : '';
        const flags = [];
        if (justOn) flags.push('<span class="flag on">↑上线</span>');
        if (justOff) flags.push('<span class="flag off">↓掉线</span>');
        if (mismatch) flags.push('<span class="flag mismatch">绑定不符</span>');
        if (macChanged) flags.push('<span class="flag mac">MAC变</span>');
        if (recentOff && !justOff) flags.push('<span class="flag recent-off">刚离线</span>');
        if (!justOn && !justOff && diffUp) flags.push('<span class="flag diff-up">较基准↑</span>');
        if (!justOn && !justOff && diffDown) flags.push('<span class="flag diff-down">较基准↓</span>');
        el.querySelector('.flags').innerHTML = flags.join('');
      }
      if (flash && (justOn || justOff)) {
        flashes.push({ el: entry.el, cls: justOn ? 'flash-on' : 'flash-off' });
      }
      if (justOn || justOff) changes.push({ ip: entry.ip, kind: justOn ? 'on' : 'off', ts: toTs });
    }
    // 批量重放闪烁动画：整页仅触发一次强制同步布局，避免 4096 格逐格 reflow。
    if (flashes.length) {
      for (const f of flashes) f.el.classList.remove('flash-on', 'flash-off');
      void $('wall-groups').offsetWidth;
      for (const f of flashes) f.el.classList.add(f.cls);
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
    if (!changes.length) {
      if (cursor === 0) {
        // 首片没有上一片可对比：不谎报「无变化」，直接给出本片事件计数（与 KPI k-up/k-down 同源）。
        const ups = occupancy?.bucket_up || [];
        const downs = occupancy?.bucket_down || [];
        const hasEvents = (ups[0] || 0) + (downs[0] || 0) > 0;
        parts.push(hasEvents
          ? `<span class="tick">首片无上一时间片基线 · 事件 ↑${ups[0] || 0} ↓${downs[0] || 0}</span>`
          : '<span class="tick">首片无上一时间片基线</span>');
      } else {
        parts.push(`<span class="tick">本时间片无状态变化 · 对比基准：${label}</span>`);
      }
    }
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
    const stats = snapshot?.stats;
    if (stats) {
      $('w-online').textContent = num(stats.online);
      $('w-total').textContent = num(stats.total);
      $('w-rate').textContent = `${(num(stats.online_rate) * 100).toFixed(1)}%`;
      $('w-online-sub').textContent = `离线 ${num(stats.offline)} 台`;
      $('w-total-sub').textContent = `扫描目标 ${num(snapshot?.scan?.targets)} 个 IP`;
    }
    const o = occupancy;
    if (!o) return;
    // KPI 与可见格子严格一致：0=未采集始终显示灰，已发现离线显示红。
    // 状态由 updateGrid 单遍写入 entry.state，避免每帧对 4096 个格子做 className 字符串匹配。
    let on = 0, off = 0, unknown = 0;
    for (const entry of slotEls.values()) {
      if (entry.state === 'on') on++;
      else if (entry.state === 'off') off++;
      else unknown++;
    }
    const total = slotEls.size || o.summary?.ip_count || 0;
    const ups = o.bucket_up || [], downs = o.bucket_down || [];
    let diff = 0;
    const baseIdx = compareMode === 'start' ? 0 : cursor - 1;
    if (compareMode !== 'none' && baseIdx >= 0) {
      for (const entry of slotEls.values()) {
        const v = resolveCell(entry, cursor).v;
        const b = resolveCell(entry, baseIdx).v;
        if (v !== 0 && v !== b) diff++;
      }
    }
    const lastBucket = Math.max(0, (o.buckets?.length || 1) - 1);
    let volatile = 0;
    for (const entry of slotEls.values()) {
      if (rowChangeInfo(entry.ip, rowMap.get(entry.ip)?.cells || [], lastBucket).changes > 0) {
        volatile++;
      }
    }
    const macChanged = [...slotEls.values()].filter((e) => e.slot.recent_mac_change).length;
    $('k-cursor').textContent = fmtFull(o.buckets?.[cursor]);
    $('k-context').textContent = `第 ${cursor + 1} / ${(o.buckets || []).length} 片 · ${bucketSecs / 60} 分钟`;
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
    // 标题按实际返回的时间片跨度展示，避免 720 桶上限下误报「7 天」。
    const spanMin = Math.round((o.buckets?.length || 0) * bucketSecs / 60);
    const spanText = spanMin >= 1440 ? `${spanMin / 1440} 天` : `${spanMin} 分钟`;
    const clampNote = rangeMinutes > spanMin + bucketSecs / 60
      ? `（请求 ${rangeMinutes >= 1440 ? rangeMinutes / 1440 + ' 天' : rangeMinutes + ' 分钟'}，受 720 时间片上限约束）`
      : '';
    $('wall-sub').textContent = `${o.subnet} · 实际覆盖 ${spanText}${clampNote} · ${bucketSecs / 60} 分钟时间片`;
    $('axis-from').textContent = fmtFull(o.buckets?.[0]);
    // 中点是整条时间轴的几何中点，不随游标移动（原先取 cursor/2 会在拖动时漂移）。
    $('axis-mid').textContent = fmtFull(o.buckets?.[Math.floor(Math.max(0, (o.buckets?.length || 1) - 1) / 2)]);
    $('axis-to').textContent = fmtFull(o.buckets?.[o.buckets.length - 1]);
    $('time-slider').max = String(Math.max(0, (o.buckets || []).length - 1));
    $('time-slider').value = String(cursor);
  }
  function renderAll(flash = false) {
    if (!occupancy) return;
    changeCache.clear();
    rowMap.clear();
    for (const row of occupancy.rows || []) rowMap.set(row.ip, row);
    syncSlots();
    buildGrid();
    updateGrid(flash);
    renderTrend();
    updateKpis();
  }
  function fetchAll() {
    fetchData();
    fetchSnapshot();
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
  }
  // 无人值守大屏的周期刷新与跟随/轮播状态解耦；网格独立全屏实时模式下加快到 10 秒。
  function isGridFullscreen() {
    const box = $('wall-groups');
    return document.fullscreenElement === box || box.classList.contains('grid-fs-fallback');
  }
  function startRefresh() {
    clearInterval(refreshTimer);
    const interval = isGridFullscreen() && fullscreenMode === 'live' && playWindow === 'live'
      ? 10_000 : 30_000;
    refreshTimer = setInterval(() => { if (!playing) fetchAll(); }, interval);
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
      // 轮播到末尾自动回到起点，适配无人值守大屏持续播放。
      cursor = cursor >= occupancy.buckets.length - 1 ? 0 : cursor + 1;
      updateGrid(true);
      renderTrend();
      updateKpis();
    }, speed);
  }
  function stopLiveScroll() {
    clearInterval(scrollTimer);
    scrollTimer = null;
    liveScrollPaused = false;
  }
  function startLiveScroll() {
    stopLiveScroll();
    const box = $('wall-groups');
    scrollTimer = setInterval(() => {
      if (liveScrollPaused || !isGridFullscreen()) return;
      const max = box.scrollHeight - box.clientHeight;
      if (max <= 4) return;
      box.scrollTop = box.scrollTop >= max - 1 ? 0 : Math.min(max, box.scrollTop + 2);
    }, 40);
  }
  function syncRangeChips() {
    document.querySelectorAll('#range-chips button').forEach((b) => {
      b.classList.toggle('active', Number(b.dataset.minutes) === rangeMinutes);
    });
    document.querySelectorAll('#bucket-chips button').forEach((b) => {
      b.classList.toggle('active', Number(b.dataset.bucket) === bucketSecs);
    });
  }
  function applyPlayWindow(win) {
    playWindow = win;
    if (win === 'live') {
      pendingPlayAfterFetch = false;
      setFollow(true);
      fetchAll();
      return;
    }
    rangeMinutes = Number(win);
    bucketSecs = rangeMinutes <= 60 ? 300 : 900;
    syncRangeChips();
    if (fullscreenMode === 'play') {
      pendingPlayAfterFetch = true;
      fetchData();
      fetchSnapshot();
    } else {
      pendingPlayAfterFetch = false;
      setFollow(true);
      fetchAll();
    }
  }
  // 网格独立全屏后按所选模式自动进入实时滚动或递增轮播。
  function applyFullscreenMode() {
    const box = $('wall-groups');
    const inGridFs = isGridFullscreen();
    if (!inGridFs) {
      stopLiveScroll();
      if (playing) stopPlay();
      startRefresh();
      return;
    }
    if (fullscreenMode === 'play') {
      stopLiveScroll();
      if (playWindow === 'live') startPlay();
      else applyPlayWindow(playWindow);
    } else {
      stopPlay();
      setFollow(true);
      startLiveScroll();
      if (playWindow !== 'live') applyPlayWindow(playWindow);
      else fetchAll();
    }
    startRefresh();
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
      if (pendingPlayAfterFetch) {
        pendingPlayAfterFetch = false;
        startPlay();
      }
    } catch (err) {
      console.error('获取大屏占用变化失败:', err);
      $('wall-live').classList.add('offline');
      $('wall-live-text').textContent = '数据加载失败';
    }
  }
  async function fetchSnapshot() {
    const seq = ++snapSeq;
    try {
      const res = await fetch('/api/snapshot', { cache: 'no-store' });
      if (res.status === 401) { showAuth(); return; }
      if (!res.ok) return;
      const data = await res.json();
      if (seq !== snapSeq) return;
      snapshot = data;
      const select = $('wall-domain');
      const names = ['all', ...(snapshot.domains || []).map((d) => d.name)];
      if (names.join('\0') !== select.dataset.key) {
        select.dataset.key = names.join('\0');
        select.replaceChildren(...names.map((v) => new Option(v === 'all' ? '全部域' : v, v)));
        select.value = domain;
      }
      renderAll(false);
    } catch (err) { console.error('获取域与槽位信息失败:', err); }
  }
  async function fetchUsage(ip) {
    const cached = usageCache.get(ip);
    if (cached && Date.now() - cached.at < 60_000) return cached.usage;
    if (usagePending.has(ip)) return usagePending.get(ip);
    const pending = (async () => {
      try {
        const res = await fetch(`/api/devices/${encodeURIComponent(ip)}/usage?limit=60`, { cache: 'no-store' });
        if (res.status === 401) { showAuth(); return []; }
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const usage = data.usage || [];
        usageCache.set(ip, { at: Date.now(), usage });
        return usage;
      } catch (_) {
        // 失败不写入缓存，避免偶发网络错误让明细永久为空。
        return [];
      } finally {
        usagePending.delete(ip);
      }
    })();
    usagePending.set(ip, pending);
    return pending;
  }
  function showAuth() {
    stopPlay();
    stopLiveScroll();
    clearInterval(refreshTimer);
    usageCache.clear();
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    $('wall-groups').classList.remove('grid-fs-fallback');
    $('auth-wall').hidden = false;
    $('auth-wall').scrollIntoView?.({ block: 'center' });
  }

  function showTooltip(event, entry) {
    const tip = $('wall-tooltip');
    const row = rowMap.get(entry.ip);
    const cur = resolveCell(entry, cursor);
    const cells = cur.cells;
    const v = cur.v;
    const state = v === 1 ? '<span class="green">在线</span>'
      : v === 2 ? '<span class="red">离线</span>' : '未发现';
    const info = rowChangeInfo(entry.ip, cells, cursor);
    const changeAt = info.idx >= 0 ? fmtFull(occupancy?.buckets?.[info.idx]) : '所选区间内无变化';
    let html = `<h4 class="mono">${esc(entry.ip)} <span class="dom-tag">${esc(entry.domain)}</span></h4>` +
      `<div class="row"><span>当前时间片状态</span><b>${state}（${esc(fmtFull(occupancy?.buckets?.[cursor]))}）</b></div>` +
      `<div class="row"><span>最近变动时间</span><b>${esc(changeAt)}</b></div>` +
      (entry.slot.binding_warning
        ? `<div class="row"><span>绑定提示</span><b class="binding-flag">⚠ ${esc(entry.slot.binding_warning)}</b></div>` : '') +
      `<div class="row"><span>区间波动次数 / 在线率</span><b>${rowChangeInfo(entry.ip, cells, (occupancy?.buckets?.length || 1) - 1).changes} 次 / ${occupancyRate(row).toFixed(1)}%</b></div>` +
      (entry.slot.note
        ? `<div class="row"><span>备注</span><b class="cyan">${esc(entry.slot.note)}</b></div>`
        : (entry.slot.mac ? `<div class="row"><span>MAC</span><b class="mono">${esc(entry.slot.mac)}</b></div>` : '')) +
      (entry.slot.hostname ? `<div class="row"><span>主机名</span><b>${esc(entry.slot.hostname)}</b></div>` : '') +
      (entry.slot.recent_mac_change ? '<div class="row"><span>48h MAC/设备变化</span><b class="violet">是</b></div>' : '') +
      (entry.slot.recent_offline ? '<div class="row"><span>刚离线标记</span><b class="amber">30 分钟内</b></div>' : '');
    tip.innerHTML = html;
    tip.hidden = false;
    const left = Math.min(event.clientX + 14, window.innerWidth - tip.offsetWidth - 12);
    const top = Math.min(event.clientY + 14, window.innerHeight - tip.offsetHeight - 12);
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${Math.max(8, top)}px`;
    // 懒加载 MAC 变化明细；配置了名字备注时不再展示 MAC 明细，突出变化与备注。
    if (entry.slot.note) return;
    fetchUsage(entry.ip).then((usage) => {
      if (tip.hidden || tip.dataset.ip !== entry.ip) return;
      const changes = [];
      for (let i = 1; i < usage.length; i++) {
        if (usage[i].mac && usage[i - 1].mac && usage[i].mac !== usage[i - 1].mac) {
          changes.push(`${fmtFull(usage[i].start_ts)} ${usage[i - 1].mac}→${usage[i].mac}`);
        }
      }
      if (changes.length && !tip.querySelector('.mac-detail')) {
        const div = document.createElement('div');
        div.className = 'row mac-detail';
        div.style.marginTop = '4px';
        div.innerHTML = `<span>MAC 变更明细</span><b class="mac-detail-val">${esc(changes.slice(-3).join('；'))}</b>`;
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
      playWindow = 'live';
      $('wall-play-window').value = 'live';
      fetchData();
    });
    $('bucket-chips').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-bucket]');
      if (!btn) return;
      document.querySelectorAll('#bucket-chips button').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      bucketSecs = Number(btn.dataset.bucket);
      playWindow = 'live';
      $('wall-play-window').value = 'live';
      fetchData();
    });
    $('wall-domain').addEventListener('change', (e) => {
      domain = e.target.value;
      gridKey = '';
      fetchAll();
    });
    $('compare-mode').addEventListener('change', (e) => { compareMode = e.target.value; renderAll(false); });
    $('cell-size').addEventListener('change', (e) => { cellSize = Number(e.target.value); gridKey = ''; renderAll(false); });
    $('show-change').addEventListener('change', (e) => { showChange = e.target.checked; renderAll(false); });
    $('only-change').addEventListener('change', (e) => { onlyChange = e.target.checked; renderAll(false); });
    $('wall-refresh').addEventListener('click', fetchAll);
    $('wall-follow').addEventListener('click', () => { setFollow(true); stopPlay(); fetchAll(); });
    $('btn-play').addEventListener('click', () => playing ? stopPlay() : startPlay());
    $('btn-next-change').addEventListener('click', () => jumpChange(1));
    $('btn-prev-change').addEventListener('click', () => jumpChange(-1));
    $('play-speed').addEventListener('change', () => { if (playing) startPlay(); });
    $('time-slider').addEventListener('input', (e) => setCursor(Number(e.target.value)));
    $('wall-fullscreen').addEventListener('click', () => {
      if (document.fullscreenElement) document.exitFullscreen();
      else document.documentElement.requestFullscreen?.();
    });
    const enterGridFs = async () => {
      const box = $('wall-groups');
      try {
        await box.requestFullscreen();
      } catch (_) {
        // 内嵌浏览器 / iframe 可能拒绝原生全屏，退化为覆盖视口的沉浸式网格全屏。
        box.classList.add('grid-fs-fallback');
        $('btn-grid-fullscreen').textContent = '退出全屏';
        gridKey = '';
        renderAll(false);
        applyFullscreenMode();
      }
    };
    const exitGridFs = () => {
      const box = $('wall-groups');
      if (document.fullscreenElement === box) {
        document.exitFullscreen();
      } else {
        box.classList.remove('grid-fs-fallback');
        $('btn-grid-fullscreen').textContent = '全屏网格';
        gridKey = '';
        renderAll(false);
        applyFullscreenMode();
      }
    };
    $('btn-grid-fullscreen').addEventListener('click', () => {
      if (isGridFullscreen()) exitGridFs();
      else enterGridFs();
    });
    $('wall-fullscreen-mode').addEventListener('change', (e) => {
      fullscreenMode = e.target.value;
      if (isGridFullscreen()) applyFullscreenMode();
    });
    $('wall-play-window').addEventListener('change', (e) => applyPlayWindow(e.target.value));
    document.addEventListener('fullscreenchange', () => {
      const inGridFs = isGridFullscreen();
      $('btn-grid-fullscreen').textContent = inGridFs ? '退出全屏' : '全屏网格';
      if (inGridFs) { gridKey = ''; renderAll(false); }
      applyFullscreenMode();
    });
    $('wall-groups').addEventListener('mouseenter', () => { liveScrollPaused = true; });
    $('wall-groups').addEventListener('mouseleave', () => { liveScrollPaused = false; });
    document.addEventListener('keydown', (e) => {
      if (e.ctrlKey || e.altKey || e.metaKey) return;
      const tag = document.activeElement?.tagName;
      const editing = ['INPUT', 'SELECT', 'TEXTAREA', 'BUTTON'].includes(tag)
        || document.activeElement?.isContentEditable;
      if (editing) return;
      if (e.key === 'f' && !e.repeat) {
        if (document.fullscreenElement) document.exitFullscreen();
        else document.documentElement.requestFullscreen?.();
      }
      if (e.key === 'ArrowRight') setCursor(cursor + 1);
      if (e.key === 'ArrowLeft') setCursor(cursor - 1);
      if (e.key === ' ') { e.preventDefault(); playing ? stopPlay() : startPlay(); }
    });
    $('wall-groups').addEventListener('click', (e) => {
      const cell = e.target.closest('.wall-slot');
      if (cell?.dataset.ip) window.LabelsUI?.open(cell.dataset.ip);
    });
    $('wall-groups').addEventListener('mouseover', (e) => {
      const cell = e.target.closest('.wall-slot');
      if (!cell) return;
      const tip = $('wall-tooltip');
      if (!tip.hidden && tip.dataset.ip === cell.dataset.ip) return;
      const entry = slotEls.get(`${cell.dataset.domain || entryDomain(cell)}\0${cell.dataset.ip}`);
      if (!entry) return;
      tip.dataset.ip = entry.ip;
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
    let resizeTimer = null;
    window.addEventListener('resize', () => {
      renderTrend();
      if (cellSize !== 0) return;
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => { gridKey = ''; renderAll(false); }, 150);
    });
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
    if (window.LabelsUI) window.LabelsUI.init(() => fetchAll());
    setFollow(true);
    startRefresh();
    await Promise.all([fetchSnapshot(), fetchData()]);
    renderAll(false);
  }
  init();
})();
