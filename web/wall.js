(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
  const num = (v, f = 0) => Number.isFinite(Number(v)) ? Number(v) : f;
  const COLORS = { 0: '#232e46', 1: '#2fe0a6', 2: '#ff6b7a' };
  const LABEL_W = 176;
  const HEADER_H = 34;

  let occupancy = null;
  let snapshot = null;
  let domain = 'all';
  let rangeMinutes = 1440;
  let bucketSecs = 1800;
  let sortMode = 'volatile';
  let foldStable = true;
  let foldDomain = true;
  let cursor = 0;
  let playing = false;
  let playTimer = null;
  let follow = true;
  let refreshTimer = null;
  let reqSeq = 0;
  let rowH = 18;
  let scrollRow = 0;
  let viewRows = [];
  let hitRows = [];
  let badgeWidth = 0;
  let cellWidth = 0;
  let matrixDirty = true;
  let lastHover = null;
  const collapsedGroups = new Set();
  const expandedStable = new Set();
  const offCanvas = document.createElement('canvas');
  const offCtx = offCanvas.getContext('2d');
  const canvas = $('matrix-canvas');
  const ctx = canvas.getContext('2d');
  const trendCanvas = $('trend-canvas');
  const trendCtx = trendCanvas.getContext('2d');

  function fmtTime(ts) {
    if (!ts) return '--';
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
  function ipKey(ip) {
    const p = String(ip || '').split('.');
    return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x))
      ? p.map((x) => String(Number(x)).padStart(3, '0')).join('.')
      : String(ip || '');
  }
  function domainOf(ip) {
    for (const d of snapshot?.domains || []) {
      if ((d.ips || []).includes(ip)) return d.name;
    }
    return '其他网段';
  }
  function rowStats(row) {
    const cells = row.cells || [];
    let changes = 0;
    let known = 0;
    for (let i = 0; i < cells.length; i++) {
      if (cells[i] === 0) continue;
      known++;
      if (i > 0 && cells[i - 1] !== 0 && cells[i] !== cells[i - 1]) changes++;
    }
    const stable = changes === 0
      ? (known === 0 ? 'unknown' : cells.some((c) => c === 1) ? 'online' : 'offline')
      : null;
    return { changes, known, stable };
  }

  function buildViewRows() {
    const rows = [...(occupancy?.rows || [])];
    const stats = new Map(rows.map((r) => [r.ip, rowStats(r)]));
    rows.sort((a, b) => {
      if (sortMode === 'ip') return ipKey(a.ip).localeCompare(ipKey(b.ip));
      if (sortMode === 'rate') {
        const ra = occupancyRate(a), rb = occupancyRate(b);
        return ra - rb || ipKey(a.ip).localeCompare(ipKey(b.ip));
      }
      return (stats.get(b.ip).changes - stats.get(a.ip).changes)
        || ipKey(a.ip).localeCompare(ipKey(b.ip));
    });
    const out = [];
    const groups = new Map();
    if (foldDomain && domain === 'all' && snapshot?.domains?.length) {
      for (const r of rows) {
        const name = domainOf(r.ip);
        if (!groups.has(name)) groups.set(name, []);
        groups.get(name).push(r);
      }
    } else {
      groups.set(domain === 'all' ? '全部 IP' : domain, rows);
    }
    for (const [name, list] of groups) {
      const volatile = list.filter((r) => !stats.get(r.ip).stable);
      const stable = list.filter((r) => stats.get(r.ip).stable);
      if (foldDomain && domain === 'all' && snapshot?.domains?.length) {
        const closed = collapsedGroups.has(name);
        out.push({ type: 'group', name, count: list.length, volatile: volatile.length, closed });
        if (closed) continue;
      }
      if (foldStable && stable.length) {
        const key = `${name}|stable`;
        const expanded = expandedStable.has(key);
        const on = stable.filter((r) => stats.get(r.ip).stable === 'online').length;
        const off = stable.filter((r) => stats.get(r.ip).stable === 'offline').length;
        out.push({ type: 'stable', key, name, count: stable.length, on, off, none: stable.length - on - off, expanded });
        if (expanded) for (const r of stable) out.push({ type: 'ip', row: r, stat: stats.get(r.ip) });
      } else {
        for (const r of stable) out.push({ type: 'ip', row: r, stat: stats.get(r.ip) });
      }
      for (const r of volatile) out.push({ type: 'ip', row: r, stat: stats.get(r.ip) });
    }
    viewRows = out;
    matrixDirty = true;
  }
  function occupancyRate(row) {
    return row?.known_buckets ? (row.online_buckets / row.known_buckets) * 100 : 0;
  }

  function syncMatrixSize() {
    const rect = $('matrix-wrap').getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(100, Math.floor(rect.width));
    const h = Math.max(100, Math.floor(rect.height));
    canvas.width = Math.floor(w * dpr);
    canvas.height = Math.floor(h * dpr);
    offCanvas.width = canvas.width;
    offCanvas.height = canvas.height;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    offCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    badgeWidth = Math.max(0, h - HEADER_H - 8);
    const buckets = (occupancy?.buckets || []).length;
    cellWidth = Math.max(1, (w - LABEL_W - 14) / Math.max(1, buckets));
    const maxScroll = Math.max(0, viewRows.length - Math.floor((h - HEADER_H) / rowH));
    scrollRow = Math.min(scrollRow, maxScroll);
    matrixDirty = true;
    drawMatrix();
  }
  function drawStaticMatrix() {
    const w = canvas.width / (ctx.getTransform().a || 1);
    const h = canvas.height / (ctx.getTransform().d || 1);
    offCtx.fillStyle = '#0d1424';
    offCtx.fillRect(0, 0, w, h);
    const buckets = (occupancy?.labels || []).length;
    const labels = occupancy?.labels || [];
    const step = Math.max(1, Math.ceil(1 / Math.max(cellWidth, 0.001) / 4));
    // 时间刻度
    offCtx.fillStyle = '#8c9ab4';
    offCtx.font = '11px ui-monospace, Consolas, monospace';
    offCtx.textBaseline = 'middle';
    for (let i = 0; i < buckets; i += step) {
      const x = LABEL_W + i * cellWidth;
      if (x > w - 40) break;
      offCtx.fillText(fmtTime(occupancy.buckets[i]), x, HEADER_H / 2);
    }
    offCtx.fillStyle = '#26314a';
    offCtx.fillRect(0, HEADER_H - 1, w, 1);
    offCtx.fillRect(LABEL_W - 1, 0, 1, h);
    hitRows = [];
    const visibleCount = Math.ceil((h - HEADER_H) / rowH) + 1;
    for (let vi = 0; vi < visibleCount; vi++) {
      const idx = scrollRow + vi;
      const item = viewRows[idx];
      if (!item) break;
      const y = HEADER_H + vi * rowH;
      hitRows.push({ ...item, idx, y, h: rowH });
      if (item.type === 'group') {
        offCtx.fillStyle = '#1b2540';
        offCtx.fillRect(0, y, w, rowH);
        offCtx.fillStyle = '#c3cee0';
        offCtx.font = 'bold 12px system-ui, sans-serif';
        offCtx.fillText(`${item.closed ? '▸' : '▾'} ${item.name}  (${item.count} IP · 波动 ${item.volatile})`, 10, y + rowH / 2);
      } else if (item.type === 'stable') {
        offCtx.fillStyle = 'rgba(255,190,92,.08)';
        offCtx.fillRect(0, y, w, rowH);
        offCtx.fillStyle = '#ffbe5c';
        offCtx.font = '12px system-ui, sans-serif';
        offCtx.fillText(`${item.expanded ? '▾' : '▸'} 稳定 IP ${item.count} 台（在线 ${item.on} / 离线 ${item.off} / 无数据 ${item.none}）· 点击${item.expanded ? '收起' : '展开'}`, 10, y + rowH / 2);
      } else {
        offCtx.fillStyle = vi % 2 ? '#10182b' : '#0d1424';
        offCtx.fillRect(0, y, w, rowH);
        offCtx.fillStyle = '#c3cee0';
        offCtx.font = '11px ui-monospace, Consolas, monospace';
        const cell = item.row;
        offCtx.fillText(cell.ip, 10, y + rowH / 2);
        const gap = rowH >= 18 ? 1 : 0;
        const bh = Math.max(2, rowH - gap * 2);
        for (let i = 0; i < buckets; i++) {
          const v = cell.cells?.[i] ?? 0;
          offCtx.fillStyle = COLORS[v] || COLORS[0];
          offCtx.fillRect(LABEL_W + i * cellWidth + gap * .5, y + gap, Math.max(1, cellWidth - gap), bh);
        }
      }
    }
    matrixDirty = false;
  }
  function drawMatrix() {
    if (matrixDirty) drawStaticMatrix();
    const w = canvas.width / (ctx.getTransform().a || 1);
    const h = canvas.height / (ctx.getTransform().d || 1);
    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(offCanvas, 0, 0, w, h);
    const x = LABEL_W + cursor * cellWidth;
    ctx.fillStyle = 'rgba(64,201,255,.14)';
    ctx.fillRect(x, HEADER_H, Math.max(2, cellWidth), h - HEADER_H);
    ctx.fillStyle = '#40c9ff';
    ctx.fillRect(x, 0, Math.max(2, cellWidth), HEADER_H);
    ctx.fillRect(x, HEADER_H, 2, h - HEADER_H);
    // 滚动条
    const track = $('matrix-scroll');
    const thumb = $('matrix-thumb');
    const maxScroll = Math.max(1, viewRows.length - Math.floor((h - HEADER_H) / rowH));
    const ratio = (h - HEADER_H) / Math.max(1, viewRows.length * rowH);
    track.hidden = ratio >= 1;
    thumb.style.height = `${Math.max(20, badgeWidth * ratio)}px`;
    thumb.style.top = `${(scrollRow / maxScroll) * Math.max(0, badgeWidth - Math.max(20, badgeWidth * ratio))}px`;
  }
  function drawTrend() {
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
    if (!data.length) return;
    const max = Math.max(1, ...data);
    const pad = 10;
    const sx = (i) => pad + (i / Math.max(1, data.length - 1)) * (w - pad * 2);
    const sy = (v) => h - pad - (v / max) * (h - pad * 2);
    trendCtx.strokeStyle = 'rgba(51,64,92,.5)';
    trendCtx.beginPath(); trendCtx.moveTo(pad, sy(max)); trendCtx.lineTo(w - pad, sy(max)); trendCtx.stroke();
    trendCtx.fillStyle = 'rgba(64,201,255,.18)';
    trendCtx.beginPath();
    trendCtx.moveTo(sx(0), h - pad);
    data.forEach((v, i) => trendCtx.lineTo(sx(i), sy(v)));
    trendCtx.lineTo(sx(data.length - 1), h - pad);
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
    const ups = occupancy.bucket_up || [], downs = occupancy.bucket_down || [];
    $('t-change-summary').textContent = `本桶 ↑${ups[cursor] ?? 0} ↓${downs[cursor] ?? 0} · 区间共有 ${ups.reduce((a, b) => a + b, 0) + downs.reduce((a, b) => a + b, 0)} 次状态变化`;
  }
  function updateKpis() {
    const o = occupancy;
    if (!o) return;
    const on = num(o.bucket_online?.[cursor]);
    const off = num(o.bucket_offline?.[cursor]);
    const total = (o.summary?.ip_count ?? on + off);
    $('k-cursor').textContent = fmtFull(o.buckets?.[cursor]);
    $('k-window').textContent = `${rangeMinutes} 分钟范围 · ${bucketSecs / 60} 分钟桶`;
    $('k-online').textContent = on;
    $('k-total').textContent = `共 ${total} 台`;
    $('k-offline').textContent = off;
    $('k-rate').textContent = `可用率 ${total ? ((on / total) * 100).toFixed(1) : '0.0'}%`;
    $('k-changes').textContent = `${num(o.bucket_up?.[cursor])} / ${num(o.bucket_down?.[cursor])}`;
    const ups = (o.bucket_up || []).reduce((a, b) => a + b, 0);
    const downs = (o.bucket_down || []).reduce((a, b) => a + b, 0);
    $('k-cum').textContent = `区间累计 ↑${ups} ↓${downs}`;
    const rows = o.rows || [];
    const volatile = rows.filter((r) => rowStats(r).changes > 0).length;
    $('k-volatile').textContent = volatile;
    $('k-stable').textContent = `稳定 ${rows.length - volatile} 台`;
    $('wall-sub').textContent = `${o.subnet} · 最近 ${rangeMinutes >= 1440 ? rangeMinutes / 1440 + ' 天' : rangeMinutes + ' 分钟'} · ${bucketSecs / 60} 分钟桶`;
    $('axis-from').textContent = fmtFull(o.buckets?.[0]);
    $('axis-mid').textContent = fmtFull(o.buckets?.[Math.floor(cursor / 2)]);
    $('axis-to').textContent = fmtFull(o.buckets?.[o.buckets.length - 1]);
    $('time-slider').max = String(Math.max(0, o.buckets.length - 1));
    $('time-slider').value = String(cursor);
    $('expanded-hint').textContent = `显示 ${viewRows.filter((r) => r.type === 'ip').length} / ${rows.length} 个 IP · ${o.buckets.length} 个时间桶`;
  }
  function renderAll() {
    if (!occupancy) return;
    buildViewRows();
    drawMatrix();
    drawTrend();
    updateKpis();
  }
  function setCursor(value, pause = true) {
    const max = Math.max(0, (occupancy?.buckets?.length || 1) - 1);
    cursor = Math.max(0, Math.min(max, value));
    if (pause && playing) stopPlay();
    if (pause && follow) setFollow(false);
    drawMatrix();
    drawTrend();
    updateKpis();
  }
  function setFollow(on) {
    follow = on;
    $('wall-follow').classList.toggle('active', on);
    $('wall-live').classList.toggle('paused', !on && !playing);
    $('wall-live-text').textContent = on ? '跟随当前' : playing ? '回放中' : '已定格';
    clearInterval(refreshTimer);
    if (on) refreshTimer = setInterval(() => { if (!playing) fetchData(); }, 30_000);
  }
  function stopPlay() {
    playing = false;
    clearInterval(playTimer);
    playTimer = null;
    $('btn-play').textContent = '▶ 播放';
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
    $('wall-live-text').textContent = '回放中';
    const speed = num($('play-speed').value, 250);
    clearInterval(playTimer);
    playTimer = setInterval(() => {
      if (cursor >= occupancy.buckets.length - 1) {
        stopPlay();
        return;
      }
      cursor++;
      drawMatrix(); drawTrend(); updateKpis();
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
      renderAll();
    } catch (err) {
      console.error('获取大屏时间轴失败:', err);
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
      matrixDirty = true;
    } catch (err) { console.error('获取域信息失败:', err); }
  }
  function showAuth() {
    stopPlay();
    clearInterval(refreshTimer);
    $('auth-wall').hidden = false;
  }
  function hitTest(event) {
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    if (y < HEADER_H) return null;
    const row = hitRows.find((r) => y >= r.y && y < r.y + r.h);
    const col = Math.floor((x - LABEL_W) / Math.max(cellWidth, 0.001));
    return { row, col: x >= LABEL_W && col >= 0 && col < (occupancy?.labels?.length || 0) ? col : -1, x, y };
  }
  function showTooltip(event, hit) {
    const tip = $('wall-tooltip');
    if (!hit?.row) { tip.hidden = true; return; }
    const h = hit.row;
    let html = '';
    if (h.type === 'group') {
      html = `<h4>${esc(h.name)}</h4><div class="row"><span>IP 总数</span><b>${h.count}</b></div><div class="row"><span>有波动</span><b>${h.volatile}</b></div>`;
    } else if (h.type === 'stable') {
      html = `<h4>稳定 IP · ${esc(h.name)}</h4><div class="row"><span>稳定在线</span><b>${h.on}</b></div><div class="row"><span>稳定离线</span><b>${h.off}</b></div><div class="row"><span>无数据</span><b>${h.none}</b></div><div class="row"><span>操作</span><b>点击${h.expanded ? '收起' : '展开'}明细</b></div>`;
    } else {
      const row = h.row;
      const v = row.cells?.[hit.col] ?? 0;
      const state = v === 1 ? '<span style="color:var(--green)">在线</span>' : v === 2 ? '<span style="color:var(--red)">离线</span>' : '未采集';
      html = `<h4 class="mono">${esc(row.ip)}</h4>` +
        (row.hostname ? `<div class="row"><span>主机名</span><b>${esc(row.hostname)}</b></div>` : '') +
        (row.mac ? `<div class="row"><span>MAC</span><b class="mono">${esc(row.mac)}</b></div>` : '') +
        `<div class="row"><span>时间</span><b>${esc(fmtFull(occupancy.buckets?.[hit.col]))}</b></div>` +
        `<div class="row"><span>状态</span><b>${state}</b></div>` +
        `<div class="row"><span>波动次数</span><b>${h.stat.changes}</b></div>` +
        `<div class="row"><span>在线率</span><b>${occupancyRate(row).toFixed(1)}%</b></div>` +
        (hit.col >= 0 ? `<div class="row"><span>本桶上/下线</span><b>${num(occupancy.bucket_up?.[hit.col])} / ${num(occupancy.bucket_down?.[hit.col])}</b></div>` : '');
    }
    tip.innerHTML = html;
    tip.hidden = false;
    const left = Math.min(event.clientX + 14, window.innerWidth - tip.offsetWidth - 12);
    const top = Math.min(event.clientY + 14, window.innerHeight - tip.offsetHeight - 12);
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${Math.max(8, top)}px`;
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
      collapsedGroups.clear();
      expandedStable.clear();
      fetchData();
    });
    $('wall-sort').addEventListener('change', (e) => { sortMode = e.target.value; matrixDirty = true; renderAll(); });
    $('fold-stable').addEventListener('change', (e) => { foldStable = e.target.checked; matrixDirty = true; renderAll(); });
    $('fold-domain').addEventListener('change', (e) => { foldDomain = e.target.checked; matrixDirty = true; renderAll(); });
    $('wall-refresh').addEventListener('click', fetchData);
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
    canvas.addEventListener('mousemove', (e) => {
      lastHover = hitTest(e);
      showTooltip(e, lastHover);
    });
    canvas.addEventListener('mouseleave', () => { $('wall-tooltip').hidden = true; lastHover = null; });
    canvas.addEventListener('click', (e) => {
      const hit = hitTest(e);
      if (!hit?.row) return;
      if (hit.row.type === 'group') {
        const name = hit.row.name;
        collapsedGroups.has(name) ? collapsedGroups.delete(name) : collapsedGroups.add(name);
      } else if (hit.row.type === 'stable') {
        const key = hit.row.key;
        expandedStable.has(key) ? expandedStable.delete(key) : expandedStable.add(key);
      } else if (hit.col >= 0) {
        setCursor(hit.col);
      }
      renderAll();
      if (lastHover) showTooltip(e, hitTest(e));
    });
    $('matrix-wrap').addEventListener('wheel', (e) => {
      e.preventDefault();
      scrollRow = Math.max(0, scrollRow + Math.sign(e.deltaY) * 3);
      matrixDirty = true;
      drawMatrix();
    }, { passive: false });
    $('matrix-thumb').addEventListener('pointerdown', (e) => {
      const thumb = e.target;
      const startY = e.clientY;
      const startTop = thumb.offsetTop;
      const move = (ev) => {
        const maxTop = Math.max(0, badgeWidth - thumb.offsetHeight);
        const ratio = maxTop > 0 ? (startTop + ev.clientY - startY) / maxTop : 0;
        const maxScroll = Math.max(1, viewRows.length - Math.floor((canvas.getBoundingClientRect().height - HEADER_H) / rowH));
        scrollRow = Math.round(Math.max(0, Math.min(1, ratio)) * maxScroll);
        matrixDirty = true;
        drawMatrix();
      };
      const up = () => { window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', up); };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', up);
    });
    window.addEventListener('resize', () => { syncMatrixSize(); drawTrend(); });
  }

  async function init() {
    bindEvents();
    try {
      const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
      const status = await res.json();
      if (status.needs_setup || !status.authenticated) { showAuth(); return; }
    } catch (err) {
      showAuth();
      return;
    }
    await fetchSnapshot();
    setFollow(true);
    await fetchData();
    syncMatrixSize();
  }
  init();
})();
