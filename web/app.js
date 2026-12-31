(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);

  let rawSnapshot = null;
  let snapshot = null;
  let socket = null;
  let reconnectTimer = null;
  let wsReconnectDelay = 1000;
  let selectedIp = null;
  let currentDomain = 'all';
  let occupancy = null;
  let occupancySeq = 0;
  let access = null;
  let accessSeq = 0;
  let snapshotSeq = 0;
  let appStarted = false;
  let authRequired = false;
  let pollTimer = null;
  let occTimer = null;
  const nativeFetch = window.fetch.bind(window);
  const charts = {};
  const detailHistory = new Map();
  const tableRows = new Map();
  const gridGroups = new Map();
  const gridCells = new Map();
  const pendingTimers = new Set();
  let lastTableData = null;
  let lastDomainKey = null;
  let lastAccessKey = null;
  let lastOccupancyKey = null;
  let sortState = { key: 'ip', dir: 1 };
  let renderQueued = false;
  let latestRenderData = null;
  let lastAccessSignature = '';
  const fetchErrors = new Map();
  let lastFocused = null;
  let configDirty = false;

  function setConfigDirty(flag) {
    configDirty = flag;
    const badge = $('config-dirty');
    if (badge) badge.hidden = !flag;
  }

  let toastTimer = null;
  function showToast(message) {
    const el = $('app-toast');
    if (!el) return;
    el.textContent = message;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 3500);
  }

  function syncOverlayState() {
    const any = [...document.querySelectorAll('.overlay')].some((o) => !o.hidden);
    document.body.style.overflow = any ? 'hidden' : '';
    return any;
  }

  function setFetchError(key, message) {
    if (message) fetchErrors.set(key, message);
    else fetchErrors.delete(key);
    const box = $('fetch-error');
    if (box) {
      const list = [...fetchErrors.values()];
      box.hidden = list.length === 0;
      box.textContent = list.join('；');
    }
    if (fetchErrors.has('snapshot')) {
      $('live-chip').classList.add('offline');
      $('live-text').textContent = '数据可能已过期';
    } else if (!fetchErrors.size && !authRequired && socket?.readyState === WebSocket.OPEN) {
      $('live-chip').classList.remove('offline');
      $('live-text').textContent = '实时连接';
    }
  }

  // 数字归一化：后端字段缺失或异常时不能直出 NaN% / undefinedms。
  const num = (v, fallback = 0) => Number.isFinite(Number(v)) ? Number(v) : fallback;
  const pct = (v) => Number.isFinite(Number(v)) ? `${(Number(v) * 100).toFixed(1)}%` : '--';
  // 合并详情完整历史与快照增量：按 IP 严格过滤（快照 recent_events 是全网事件），
  // 去重键含 ip，保留最新 500 条，防止历史冻结、降级或混入其它设备事件。
  const mergeEvents = (full, incremental, ip) => {
    const seen = new Set();
    const out = [];
    for (const event of [...(full || []), ...(incremental || [])]) {
      if (ip && event.ip !== ip) continue;
      const key = `${event.ip}|${event.ts}|${event.kind}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(event);
    }
    out.sort((a, b) => num(a.ts) - num(b.ts));
    return out.slice(-500);
  };
  const trackTimer = (fn, ms) => {
    const id = setTimeout(() => { pendingTimers.delete(id); fn(); }, ms);
    pendingTimers.add(id);
    return id;
  };
  const clearTrackedTimers = () => {
    for (const id of pendingTimers) clearTimeout(id);
    pendingTimers.clear();
  };

  const axisStyle = {
    axisLine: { lineStyle: { color: '#33405c' } },
    axisLabel: { color: '#8c9ab4', fontSize: 11 },
    splitLine: { lineStyle: { color: 'rgba(51,64,92,.45)' } },
  };
  const tooltipStyle = {
    backgroundColor: '#141b2e', borderColor: '#33405c',
    textStyle: { color: '#e7edf8', fontSize: 12 },
  };
  const trendGradient = new echarts.graphic.LinearGradient(0, 0, 0, 1, [
    { offset: 0, color: 'rgba(64,201,255,.35)' },
    { offset: 1, color: 'rgba(64,201,255,0)' },
  ]);
  const occMarkArea = {
    silent: true,
    data: [
      [{ xAxis: 80, yAxis: 0.5, itemStyle: { color: 'rgba(47,224,166,.05)' } }, { xAxis: 100, yAxis: 1.5 }],
      [{ xAxis: 0, yAxis: 0.5, itemStyle: { color: 'rgba(167,139,250,.05)' } }, { xAxis: 80, yAxis: 1.5 }],
      [{ xAxis: 80, yAxis: -0.5, itemStyle: { color: 'rgba(255,190,92,.05)' } }, { xAxis: 100, yAxis: 0.5 }],
      [{ xAxis: 0, yAxis: -0.5, itemStyle: { color: 'rgba(140,154,180,.05)' } }, { xAxis: 80, yAxis: 0.5 }],
    ],
  };
  const occMarkLine = {
    silent: true, symbol: 'none',
    lineStyle: { color: 'rgba(140,154,180,.55)', type: 'dashed', width: 1 },
    label: { show: false },
    data: [{ xAxis: 80 }, { yAxis: 0.5 }],
  };

  // 图表高频更新一律走 merge，保留 legend / dataZoom 状态并避免入场动画重播。
  const chartUpdate = { notMerge: false };
  const chartAria = { enabled: true };
  // 数据未变化则完全跳过 setOption，避免无意义 canvas 重绘与 tooltip 闪烁。
  function chartUnchanged(chart, sig) {
    const dom = chart.getDom();
    if (!dom) return false;
    if (dom.dataset.sig === sig) return true;
    dom.dataset.sig = sig;
    return false;
  }

  function resizeCharts() {
    for (const chart of Object.values(charts)) {
      const dom = chart.getDom();
      if (dom?.isConnected && dom.clientWidth > 0 && dom.clientHeight > 0) chart.resize();
    }
  }

  function initCharts() {
    charts.status = echarts.init($('chart-status'), null, { renderer: 'canvas' });
    charts.uptime = echarts.init($('chart-uptime'), null, { renderer: 'canvas' });
    charts.trend = echarts.init($('chart-trend'), null, { renderer: 'canvas' });
    charts.occupancy = echarts.init($('chart-occupancy'), null, { renderer: 'canvas' });
    charts.uptime.on('click', (params) => {
      const device = snapshot?.devices.find((d) => d.ip === params.name);
      if (device) openDetail(device);
    });
    charts.occupancy.on('click', (params) => {
      const ip = params.data?.ip;
      const device = (snapshot?.devices || []).find((d) => d.ip === ip)
        || (rawSnapshot?.devices || []).find((d) => d.ip === ip);
      if (device) openDetail(device);
    });
    // 详情弹窗初始为 hidden，0×0 初始化会有警告；改为首次打开详情时懒初始化。
    let raf = 0;
    window.addEventListener('resize', () => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(resizeCharts);
    });
    if (typeof ResizeObserver !== 'undefined') {
      let roTimer = 0;
      const ro = new ResizeObserver(() => {
        clearTimeout(roTimer);
        roTimer = setTimeout(resizeCharts, 120);
      });
      for (const id of ['chart-status', 'chart-uptime', 'chart-trend', 'chart-occupancy', 'chart-device']) {
        ro.observe($(id));
      }
    }
    // bfcache 恢复不重载脚本：persisted=true 时保留实例，仅重算尺寸。
    window.addEventListener('pagehide', (event) => {
      if (!event.persisted) Object.values(charts).forEach((chart) => chart.dispose());
    });
    window.addEventListener('pageshow', (event) => {
      if (event.persisted) requestAnimationFrame(resizeCharts);
    });
  }

  function ensureDeviceChart() {
    if (!charts.device) {
      charts.device = echarts.init($('chart-device'), null, { renderer: 'canvas' });
    }
    const dom = charts.device.getDom();
    const w = dom?.clientWidth || 0;
    const h = dom?.clientHeight || 0;
    if (w > 0 && h > 0 && (charts.device._lastW !== w || charts.device._lastH !== h)) {
      charts.device.resize();
      charts.device._lastW = w;
      charts.device._lastH = h;
    }
  }

  function fmtDuration(ms) {
    if (!ms || ms <= 0) return '0m';
    const minutes = Math.floor(ms / 60000);
    const days = Math.floor(minutes / 1440);
    const hours = Math.floor((minutes % 1440) / 60);
    const mins = minutes % 60;
    if (days > 0) return `${days}d ${hours}h`;
    if (hours > 0) return `${hours}h ${mins}m`;
    return `${mins}m`;
  }

  function fmtTime(ts) {
    return new Date(ts).toLocaleTimeString('zh-CN', { hour12: false });
  }

  function fmtDateTime(ts) {
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }

  function fmtFullTime(ts) {
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  // null / undefined / 非正数表示「未探测」，不得显示成 0.0 ms。
  function fmtLatency(ms) {
    if (ms === null || ms === undefined || ms === '') return '--';
    const n = Number(ms);
    return Number.isFinite(n) && n > 0 ? `${n.toFixed(1)} ms` : '--';
  }

  // IPv4 四段补零后按数值序比较，IPv6 保持字符串序；避免 10 排在 9 前。
  function ipSortKey(ip) {
    const parts = String(ip || '').split('.');
    if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p))) {
      return parts.map((p) => String(Number(p)).padStart(3, '0')).join('.');
    }
    return String(ip || '');
  }

  // 点阵四象图：在线率取「已知时间桶中在线的比例」；80% 为长期/偶发分界。
  function occupancyRate(row) {
    if (!row || !row.known_buckets) return 0;
    return (row.online_buckets / row.known_buckets) * 100;
  }

  function quadrantOf(row) {
    const stable = occupancyRate(row) >= 80;
    if (row.current_online) {
      return stable
        ? { key: 'long_online', label: '长期在线', color: '#2fe0a6' }
        : { key: 'occasional', label: '偶发在线', color: '#a78bfa' };
    }
    return stable
      ? { key: 'abnormal', label: '异常掉线', color: '#ffbe5c' }
      : { key: 'long_offline', label: '长期离线', color: '#8c9ab4' };
  }

  // 同一排内的纵向微抖动，避免在线率接近的 IP 完全重叠；按 IP 稳定哈希，刷新不跳动。
  // 接入类型：默认按最近 24 小时滚动窗口，由后端按合并后的同 MAC 在线区间计算。
  const ACCESS_LABELS = { lan: 'LAN 接入', wifi: '疑似 WiFi 接入', unknown: '样本不足' };
  function accessInfoForMac(mac) {
    if (!mac || !access?.by_mac) return null;
    return access.by_mac[String(mac).toUpperCase()] || null;
  }
  function accessBadgeHtml(mac) {
    const info = accessInfoForMac(mac);
    if (!info) return '';
    return `<span class="access-badge ${esc(info.kind)}" title="${esc(info.reason)}">${esc(ACCESS_LABELS[info.kind] || info.kind)}</span>`;
  }

  function bandJitter(ip) {
    let hash = 2166136261;
    for (const ch of String(ip)) {
      hash ^= ch.charCodeAt(0);
      hash = Math.imul(hash, 16777619);
    }
    return ((hash >>> 0) / 4294967295 - 0.5) * 0.6;
  }

  function updateDomainOptions(data) {
    const names = ['all', ...(data.domains || []).map((domain) => domain.name)];
    const key = names.join('\0');
    const select = $('domain-select');
    const prev = currentDomain;
    if (key === lastDomainKey) {
      if (select.value !== currentDomain) select.value = currentDomain;
      return;
    }
    lastDomainKey = key;
    if (!names.includes(currentDomain)) currentDomain = 'all';
    // 仅在域集合真正变化时重建，避免下拉展开期间被推送收起。
    select.replaceChildren(...names.map((value) => new Option(value === 'all' ? '全部域' : value, value)));
    select.value = currentDomain;
    // 域被删除导致静默回退时，补拉按域数据，避免旧域面板残留。
    if (prev !== currentDomain && appStarted) {
      fetchOccupancy();
      fetchAccess();
    }
  }

  function domainData(data) {
    if (!data) return data;
    if (currentDomain === 'all') return data;
    const domain = (data.domains || []).find((item) => item.name === currentDomain);
    if (!domain) return { ...data, devices: [], stats: { ...data.stats, total: 0, online: 0, offline: 0, online_rate: 0 }, trend: data.trend, recent_events: [] };
    const ips = new Set(domain.ips);
    return {
      ...data,
      devices: domain.devices,
      stats: domain.stats,
      trend: domain.trend,
      recent_events: data.recent_events.filter((event) => ips.has(event.ip)),
    };
  }

  function renderKpis(data) {
    const s = data.stats || {};
    const scan = data.scan || {};
    $('kpi-online').textContent = num(s.online);
    $('kpi-total').textContent = num(s.total);
    $('kpi-targets').textContent = num(scan.targets);
    $('kpi-rate').textContent = pct(s.online_rate);
    $('kpi-uptime').textContent = fmtDuration(num(s.total_online_ms));
    $('kpi-duration').textContent = `${num(scan.duration_ms)}ms`;
    $('kpi-cycle').textContent = num(scan.cycles);
    $('kpi-interval').textContent = num(data.config?.scan_interval_secs);
    $('kpi-online-sub').textContent = `${num(s.offline)} 台离线`;
    $('last-update').textContent = fmtTime(data.generated_at);
    $('subnet-info').textContent = currentDomain === 'all'
      ? `全部域：${(scan.subnets || []).join(', ') || '未配置'}`
      : `当前域：${currentDomain}`;
  }

  function renderMaintenance(data) {
    const maintenance = data.maintenance || {};
    const counts = maintenance.counts || {};
    const prune = maintenance.last_prune;
    const size = counts.db_bytes ? `${(counts.db_bytes / 1024 / 1024).toFixed(1)} MB` : '--';
    const cleaned = prune
      ? `事件 ${prune.events} / 设备 ${prune.devices} / 区间 ${prune.usage}`
      : '尚未清理';
    $('maintenance-info').textContent =
      `数据维护：事件 ${counts.events ?? 0} 条 · 使用段 ${counts.usage ?? 0} · ${size} · ` +
      `保留 ${maintenance.retention_days ?? '--'} 天 · 上次清理 ${prune ? fmtTime(prune.at) : '--'}（${cleaned}）`;
  }

  function renderStatusChart(data) {
    const s = data.stats || {};
    if (chartUnchanged(charts.status, `${s.online}|${s.offline}`)) return;
    charts.status.setOption({
      aria: chartAria,
      animation: false,
      tooltip: { ...tooltipStyle, trigger: 'item', formatter: '{b}: {c} 台 ({d}%)' },
      legend: { bottom: 4, textStyle: { color: '#8c9ab4' }, itemWidth: 10, itemHeight: 10 },
      series: [{
        type: 'pie', radius: ['52%', '76%'], center: ['50%', '46%'],
        avoidLabelOverlap: true, itemStyle: { borderColor: '#141b2e', borderWidth: 3 },
        label: { show: true, color: '#e7edf8', formatter: '{b}\n{c}', fontSize: 12 },
        labelLine: { lineStyle: { color: '#33405c' } },
        data: [
          { value: num(s.online), name: '在线', itemStyle: { color: '#2fe0a6' } },
          { value: num(s.offline), name: '离线', itemStyle: { color: '#ff6b7a' } },
        ],
      }],
    }, chartUpdate);
  }

  function renderUptimeChart(data) {
    const top = [...(data.devices || [])]
      .sort((a, b) => num(b.total_online_ms) - num(a.total_online_ms))
      .slice(0, 10)
      .reverse();
    const sig = top.map((d) => `${d.ip}:${d.total_online_ms}:${d.online ? 1 : 0}:${Math.round(num(d.availability) * 1000)}`).join(',');
    if (chartUnchanged(charts.uptime, sig)) return;
    charts.uptime.setOption({
      aria: chartAria,
      animation: false,
      grid: { left: 96, right: 56, top: 12, bottom: 22 },
      tooltip: { ...tooltipStyle, trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: (items) => {
        const item = items[0];
        const device = data.devices.find((d) => d.ip === item.name);
        return `${esc(item.name)}<br/>累计在线：<b>${fmtDuration(item.value)}</b>` +
          (device ? `<br/>可用率：${esc(pct(device.availability))}` : '');
      } },
      xAxis: { type: 'value', ...axisStyle, axisLabel: { ...axisLabel(), formatter: (v) => fmtDuration(v) } },
      yAxis: { type: 'category', data: top.map((d) => d.ip), ...axisStyle, splitLine: { show: false } },
      series: [{
        type: 'bar', barWidth: 14,
        itemStyle: { borderRadius: [0, 6, 6, 0], color: (p) => top[p.dataIndex]?.online ? '#2fe0a6' : '#7f8da8' },
        data: top.map((d) => num(d.total_online_ms)),
      }],
    }, chartUpdate);
  }

  function axisLabel() { return { color: '#8c9ab4', fontSize: 11 }; }

  function renderTrendChart(data) {
    const trend = data.trend || { counts: [], from: 0, bucket_ms: 0 };
    const points = (trend.counts || []).map((count, i) => [
      num(trend.from) + i * num(trend.bucket_ms),
      num(count),
    ]);
    $('trend-range').textContent = `近 ${num(data.config?.trend_hours)} 小时`;
    const sig = `${trend.from}|${trend.bucket_ms}|${data.config?.trend_hours}|${(trend.counts || []).join(',')}`;
    if (chartUnchanged(charts.trend, sig)) return;
    charts.trend.setOption({
      aria: chartAria,
      animation: false,
      grid: { left: 38, right: 18, top: 18, bottom: 26 },
      tooltip: { ...tooltipStyle, trigger: 'axis', formatter: (items) => {
        const item = items[0];
        return `${fmtDateTime(item.value[0])}<br/>在线数：<b>${esc(num(item.value[1]))}</b>`;
      } },
      xAxis: { type: 'time', ...axisStyle, axisLabel: { ...axisLabel(), formatter: (v) => fmtDateTime(v) } },
      yAxis: { type: 'value', minInterval: 1, ...axisStyle },
      series: [{
        type: 'line', data: points, smooth: true, showSymbol: false,
        lineStyle: { color: '#40c9ff', width: 2 },
        areaStyle: { color: trendGradient },
        markPoint: { symbol: 'circle', symbolSize: 0, data: [] },
      }],
    }, chartUpdate);
  }

  function renderEvents(data) {
    const feed = $('event-feed');
    const events = [...(data.recent_events || [])]
      .sort((a, b) => num(b.ts) - num(a.ts))
      .slice(0, 80);
    const sig = events.map((event) => `${event.ts}|${event.ip}|${event.kind}`).join(';');
    if (sig === feed.dataset.sig) return;
    const scroll = feed.scrollTop;
    feed.dataset.sig = sig;
    if (!events.length) {
      feed.innerHTML = '<div class="empty">等待状态变更事件…</div>';
      return;
    }
    feed.innerHTML = events.map((event) => `
      <div class="event-row">
        <span class="event-time">${esc(fmtTime(event.ts))}</span>
        <span class="event-ip mono">${esc(event.ip)}</span>
        <span class="event-badge ${event.kind === 'online' ? 'on' : 'off'}">${event.kind === 'online' ? '上线' : '离线'}</span>
        <span class="event-lat">${event.kind === 'online' ? esc(fmtLatency(event.latency_ms)) : ''}</span>
      </div>`).join('');
    feed.scrollTop = scroll;
  }

  function tableCellHtml(d, key) {
    switch (key) {
      case 'ip': return esc(d.ip);
      case 'mac': return `${esc(d.mac || '--')} ${accessBadgeHtml(d.mac)}` +
        (d.binding_warning && d.observed_mac ? `<div class="label-mac">实际 ${esc(d.observed_mac)}</div>` : '');
      case 'note': return d.note
        ? `<b class="label-name">${esc(d.note)}</b>${d.binding_warning ? '<span class="binding-flag">⚠ 绑定不符</span>' : ''}`
        : (d.binding_warning ? '<span class="binding-flag">⚠ 绑定不符</span>' : '--');
      case 'hostname': return esc(d.hostname || '--');
      case 'vendor': return esc(d.vendor || '--');
      case 'status': return `<span class="status ${d.online ? 'on' : 'off'}">${d.online ? '在线' : '离线'}</span>`;
      case 'latency': return esc(fmtLatency(d.latency_ms));
      case 'method': return esc(({ icmp: 'ICMP', tcp: 'TCP', arp: '主动 ARP' })[d.method] || '--');
      case 'uptime': return esc(fmtDuration(d.total_online_ms));
      case 'availability': return esc(pct(d.availability));
      case 'sessions': return esc(num(d.sessions));
      case 'last_seen': return esc(fmtTime(d.last_seen));
      default: return '';
    }
  }

  function setCell(td, key, html) {
    if (td.dataset.val !== html) {
      td.dataset.val = html;
      td.innerHTML = html;
    }
  }

  function renderTable(data) {
    const body = $('device-list-body');
    const keyword = $('search').value.trim().toLowerCase();
    const status = $('filter-status').value;
    const devices = data.devices || [];
    const rows = devices.filter((device) => {
      if (status !== 'all' && (status === 'online') !== device.online) return false;
      if (!keyword) return true;
      return [device.ip, device.mac, device.hostname, device.note, device.vendor].some((v) => String(v || '').toLowerCase().includes(keyword));
    });
    const cmpVal = (d, key) => {
      switch (key) {
        case 'ip': return ipSortKey(d.ip);
        case 'mac': return d.mac || '';
        case 'note': return d.note || '';
        case 'hostname': return d.hostname || '';
        case 'vendor': return d.vendor || '';
        case 'status': return d.online ? 1 : 0;
        case 'latency': return num(d.latency_ms, -1);
        case 'method': return d.method || '';
        case 'uptime': return num(d.total_online_ms);
        case 'availability': return num(d.availability);
        case 'sessions': return num(d.sessions);
        case 'last_seen': return num(d.last_seen);
        default: return 0;
      }
    };
    rows.sort((a, b) => {
      const va = cmpVal(a, sortState.key);
      const vb = cmpVal(b, sortState.key);
      const delta = typeof va === 'string' ? va.localeCompare(vb) : va - vb;
      // 同值时按补零 IP 序兜底，避免 192.168.1.10 排在 192.168.1.9 前面。
      return (delta || ipSortKey(a.ip).localeCompare(ipSortKey(b.ip))) * sortState.dir;
    });
    $('device-count').textContent = `${rows.length} / ${devices.length} 条`;
    // 清单默认折叠：折叠时仅更新计数，不生成几百行不可见 DOM。
    lastTableData = data;
    if (body.hidden) return;
    const tbody = $('device-tbody');
    const keys = ['ip', 'mac', 'note', 'hostname', 'vendor', 'status', 'latency', 'method', 'uptime', 'availability', 'sessions', 'last_seen'];
    if (!rows.length) {
      tableRows.clear();
      tbody.replaceChildren();
      const empty = document.createElement('tr');
      empty.dataset.empty = '1';
      empty.innerHTML = '<td colspan="12" class="table-empty">没有匹配的设备</td>';
      tbody.appendChild(empty);
      return;
    }
    const placeholder = tbody.querySelector('tr[data-empty]');
    if (placeholder) placeholder.remove();
    const keep = new Set();
    rows.forEach((d, index) => {
      keep.add(d.ip);
      let entry = tableRows.get(d.ip);
      if (!entry) {
        const tr = document.createElement('tr');
        tr.dataset.ip = d.ip;
        const cells = keys.map(() => {
          const td = document.createElement('td');
          tr.appendChild(td);
          return td;
        });
        entry = { tr, cells };
        tableRows.set(d.ip, entry);
      }
      keys.forEach((key, i) => setCell(entry.cells[i], key, tableCellHtml(d, key)));
      if (tbody.children[index] !== entry.tr) {
        tbody.insertBefore(entry.tr, tbody.children[index] || null);
      }
    });
    for (const [ip, entry] of tableRows) {
      if (!keep.has(ip)) {
        entry.tr.remove();
        tableRows.delete(ip);
      }
    }
  }

  function gridTooltipHtml(slot, domain) {
    const arpOnly = slot.online && slot.method === 'arp';
    const status = !slot.discovered ? '未发现' : arpOnly ? 'ARP 在线' : slot.online ? '在线' : '离线';
    const statusCls = !slot.discovered ? 'muted' : arpOnly ? 'orange' : slot.online ? 'green' : 'red';
    const method = ({ icmp: 'ICMP', tcp: 'TCP', arp: '主动 ARP' })[slot.method] || '--';
    const device = (snapshot?.devices || []).find((d) => d.ip === slot.ip);
    const recent = (snapshot?.recent_events || [])
      .filter((event) => event.ip === slot.ip)
      .sort((a, b) => b.ts - a.ts)
      .slice(0, 3)
      .map((event) => `${fmtTime(event.ts)} ${event.kind === 'online' ? '上线' : '离线'}`)
      .join(' · ');
    const activity = slot.recent_offline
      ? '<span class="orange">刚离线 30 分钟内</span>'
      : slot.recent_mac_change
        ? '<span class="white">48h 内 MAC/设备变化</span>'
        : '无';
    return `
      <h4>${esc(slot.ip)} <span class="${statusCls}">${status}</span></h4>
      <div class="row"><span>所属域</span><b>${esc(domain.name)}</b></div>
      ${slot.binding_warning ? `<div class="row"><span>绑定提示</span><b class="binding-flag">⚠ ${esc(slot.binding_warning)}</b></div>` : ''}
      <div class="row"><span>近期标记</span><b>${activity}</b></div>
      <div class="row"><span>主机名</span><b>${esc(slot.hostname || '--')}</b></div>
      ${slot.vendor ? `<div class="row"><span>厂商</span><b>${esc(slot.vendor)}</b></div>` : ''}
      ${arpOnly ? '<div class="row"><span>判定说明</span><b class="orange">仅主动 ARP 回复判在线（ICMP/TCP 未命中），置信度较低</b></div>' : ''}
      ${slot.note
        ? `<div class="row"><span>备注</span><b class="cyan">${esc(slot.note)}</b></div>`
        : `<div class="row"><span>MAC</span><b>${esc(slot.mac || '--')} ${accessBadgeHtml(slot.mac)}</b></div>
           ${(() => {
             const info = accessInfoForMac(slot.mac);
             return info ? `<div class="row"><span>接入判定</span><b>${esc(info.reason)}</b></div>` : '';
           })()}`}
      <div class="row"><span>延迟 / 方式</span><b>${esc(fmtLatency(slot.latency_ms))} / ${method}</b></div>
      <div class="row"><span>累计在线</span><b>${esc(fmtDuration(slot.total_online_ms))}</b></div>
      <div class="row"><span>可用率 / 上线</span><b>${esc(pct(slot.availability))} / ${esc(num(slot.sessions))}</b></div>
      <div class="row"><span>最近探测</span><b>${slot.last_seen ? esc(fmtFullTime(slot.last_seen)) : '--'}</b></div>
      ${device?.open_ports?.length ? `<div class="row"><span>开放端口</span><b>${esc(device.open_ports.join(', '))}</b></div>` : ''}
      ${device?.service_info ? `<div class="row"><span>服务探查</span><b>${esc(device.service_info)}</b></div>` : ''}
      <div class="hist">最近状态：${esc(recent || '暂无')}</div>`;
  }

  function positionGridTooltip(event) {
    const tip = $('grid-tooltip');
    const left = Math.min(event.clientX + 14, window.innerWidth - tip.offsetWidth - 12);
    const top = Math.min(event.clientY + 14, window.innerHeight - tip.offsetHeight - 12);
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${Math.max(8, top)}px`;
  }

  function renderGrid(data) {
    const container = $('ip-grid');
    if (!container || !data) return;
    const tip = $('grid-tooltip');
    const tipIp = tip.hidden ? null : tip.dataset.ip;
    const tipDomain = tip.hidden ? null : tip.dataset.domain;
    const filter = $('grid-filter').value;
    // 过滤下沉到容器属性，一次属性变更代替 4096 次类名变更与 opacity 过渡。
    if (container.dataset.filter !== filter) container.dataset.filter = filter;
    const showLabels = $('grid-labels').checked;
    const configuredCols = Number($('grid-cols').value);
    const domains = currentDomain === 'all'
      ? (data.domains || [])
      : (data.domains || []).filter((domain) => domain.name === currentDomain);
    let total = 0;
    let online = 0;
    let discovered = 0;
    const activeKeys = new Set();

    if (!domains.length) {
      gridGroups.clear();
      gridCells.clear();
      const configured = (rawSnapshot?.scan?.subnets || []).length > 0 || (data.domains || []).length > 0;
      container.replaceChildren(Object.assign(document.createElement('div'), {
        className: 'grid-empty',
        textContent: configured
          ? `当前显示域「${currentDomain}」已不存在，请重新选择显示域。`
          : '尚未配置扫描网段，不会自动展开本机网卡的所有 IP。请点击右上角「参数设置」填写 CIDR（如 192.168.1.0/24），保存后即开始扫描并显示实时状态网格。',
      }));
    } else {
      // 复用已有 group 节点并按期望顺序原地插入；顺序未变时零 DOM 操作，
      // 避免每次快照 detach→reattach 触发 4096 格整块布局与 :hover 闪烁。
      let prev = null;
      const activeGroups = new Set();
      domains.forEach((domain) => {
        activeGroups.add(domain.name);
        const slots = domain.slots || [];
        total += slots.length;
        online += slots.filter((slot) => slot.online).length;
        discovered += slots.filter((slot) => slot.discovered).length;

        let groupEntry = gridGroups.get(domain.name);
        if (!groupEntry) {
          const group = document.createElement('div');
          group.className = 'ip-group';
          const title = document.createElement('div');
          title.className = 'ip-group-title';
          const cells = document.createElement('div');
          cells.className = 'ip-cells';
          group.appendChild(title);
          group.appendChild(cells);
          groupEntry = { group, title, cells };
          gridGroups.set(domain.name, groupEntry);
        }
        const { group, title, cells } = groupEntry;
        title.hidden = domains.length <= 1;
        const nextTitle = `${domain.name} · ${slots.length} 个槽位${domain.slots_truncated ? '（已截断）' : ''}`;
        if (title.textContent !== nextTitle) title.textContent = nextTitle;
        const cols = configuredCols > 0
          ? configuredCols
          : Math.max(8, Math.min(48, Math.ceil(Math.sqrt(slots.length))));
        if (cells.dataset.cols !== String(cols)) {
          cells.dataset.cols = String(cols);
          cells.style.setProperty('--cols', cols);
        }
        // 新创建的 group 尚未挂载时必须插入容器：此时 previousElementSibling 为 null，
        // 若只比较兄弟节点会与 prev=null 相等而漏插，导致整个网格为空。
        if (group.parentElement !== container || group.previousElementSibling !== prev) {
          container.insertBefore(group, prev ? prev.nextSibling : container.firstChild);
        }
        prev = group;

        slots.forEach((slot, i) => {
          const key = `${domain.name}\0${slot.ip}`;
          activeKeys.add(key);
          const state = !slot.discovered ? 'undiscovered'
            : slot.online && slot.method === 'arp' ? 'arp'
            : slot.online ? 'online' : 'offline';
          const method = slot.online && ['icmp', 'tcp', 'arp'].includes(slot.method)
            ? slot.method : 'none';
          // 三个维度各自一条竖条，互不覆盖：状态 / 探测方式 / 近期活动。
          const activity = slot.recent_offline ? 'recent-offline'
            : slot.recent_mac_change ? 'recent-mac' : 'none';
          const showLabel = showLabels && slot.discovered;
          const sig = `${state}|${method}|${activity}|${showLabel}|${slot.binding_warning || ''}`;
          let entry = gridCells.get(key);
          if (!entry) {
            const cell = document.createElement('div');
            const bars = document.createElement('div');
            bars.className = 'slot-bars';
            const barEls = [0, 1, 2].map(() => {
              const bar = document.createElement('span');
              bar.className = 'bar';
              bars.appendChild(bar);
              return bar;
            });
            cell.appendChild(bars);
            entry = { cell, barEls, label: null, sig: '' };
            gridCells.set(key, entry);
          }
          const { cell, barEls } = entry;
          if (entry.sig !== sig) {
            entry.sig = sig;
            cell.className = `slot ${state} ${activity}${slot.binding_warning ? ' binding-mismatch' : ''}`;
            barEls[0].className = `bar bar-state ${state}`;
            barEls[1].className = `bar bar-method ${method}`;
            barEls[2].className = `bar bar-activity ${activity}`;
            if (showLabel) {
              if (!entry.label) {
                entry.label = document.createElement('span');
                entry.label.className = 'slot-label';
                cell.appendChild(entry.label);
              }
              entry.label.textContent = slot.ip.split('.').pop();
            } else if (entry.label) {
              entry.label.remove();
              entry.label = null;
            }
          }
          cell._slot = slot;
          cell._domain = domain;
          if (cells.children[i] !== cell) {
            cells.insertBefore(cell, cells.children[i] || null);
          }
        });
        while (cells.children.length > slots.length) cells.lastChild.remove();
      });
      for (const [name, entry] of gridGroups) {
        if (!activeGroups.has(name)) {
          entry.group.remove();
          gridGroups.delete(name);
        }
      }
    }
    for (const [key, entry] of gridCells) {
      if (!activeKeys.has(key)) {
        entry.cell.remove();
        gridCells.delete(key);
      }
    }
    $('grid-meta').innerHTML = `
      <span>总槽位 <b>${total}</b></span>
      <span>已发现 <b>${discovered}</b></span>
      <span>在线 <b class="green">${online}</b></span>
      <span>离线 <b class="red">${discovered - online}</b></span>
      <span>当前域 <b>${esc(currentDomain === 'all' ? '全部域' : currentDomain)}</b></span>
      <span>刷新时间 <b>${data.generated_at ? esc(fmtTime(data.generated_at)) : '--'}</b></span>`;
    // 悬浮提示不再因推送强制消失：若原格子仍存在则原地刷新内容。
    if (tipIp && tipDomain) {
      const entry = gridCells.get(`${tipDomain}\0${tipIp}`);
      if (entry) {
        tip.innerHTML = gridTooltipHtml(entry.cell._slot, entry.cell._domain);
        tip.hidden = false;
      } else {
        tip.hidden = true;
      }
    }
  }

  // 「全红」自诊断：本轮在线为 0 时展示三通道命中统计与建议，帮助区分
  // 探测通道被拦（ICMP 不可用 / TCP 全关）与网络里确实没有设备。
  function syncProbeDiag(data) {
    const el = $('probe-diag');
    if (!el) return;
    const scan = data.scan || {};
    const stats = data.stats || {};
    const targets = scan.targets || 0;
    if (targets === 0 || (scan.cycles || 0) === 0 || stats.online > 0) {
      el.hidden = true;
      return;
    }
    const icmp = scan.icmp_available ? '可用' : '不可用';
    const base = `诊断：ICMP ${icmp} · TCP 命中 ${scan.tcp_hits ?? 0} · ICMP 命中 ${scan.icmp_hits ?? 0} · ARP 表 ${scan.arp_entries ?? 0} 条`;
    el.textContent = (scan.tcp_hits ?? 0) === 0 && (scan.icmp_hits ?? 0) === 0
      ? `${base} · 全部通道未命中：建议以管理员运行启用 ICMP，或在参数设置增加常见端口（445/80/3389…），并确认防火墙放行`
      : `${base} · 部分通道未命中，请核对端口与防火墙设置`;
    el.hidden = false;
  }

  function render(data) {
    if (!data || !data.stats) return;
    rawSnapshot = data;
    syncSetupGuide(data);
    syncProbeDiag(data);
    updateDomainOptions(data);
    snapshot = domainData(data);
    renderKpis(snapshot);
    renderMaintenance(snapshot);
    renderStatusChart(snapshot);
    renderUptimeChart(snapshot);
    renderTrendChart(snapshot);
    renderEvents(snapshot);
    renderTable(snapshot);
    renderGrid(snapshot);
    if (selectedIp && !$('detail-overlay').hidden) {
      const device = data.devices.find((d) => d.ip === selectedIp);
      // 以完整 500 条详情历史为底，合并本设备快照增量，既不被 200 条降级覆盖也不冻结。
      if (device) {
        const merged = mergeEvents(detailHistory.get(selectedIp) || [], data.recent_events, selectedIp);
        detailHistory.set(selectedIp, merged);
        renderDetail(device, merged);
      } else {
        // 设备已被清理或移出网段时关闭详情，避免展示过期数据。
        closeOverlay('detail-overlay');
      }
    }
  }

  // 未配置扫描网段时的三步引导卡：展示本机网卡段供参考，配置后自动隐藏。
  let guideSig = '';
  function syncSetupGuide(data) {
    const guide = $('setup-guide');
    if (!guide) return;
    const subnets = data.config?.subnets || [];
    const empty = subnets.length === 0;
    if (guide.hidden !== !empty) guide.hidden = !empty;
    if (!empty) return;
    const detected = data.scan?.detected_subnets || [];
    const sig = detected.join('|');
    if (sig === guideSig) return;
    guideSig = sig;
    const box = $('guide-subnets');
    box.replaceChildren(...(detected.length
      ? detected.map((cidr) => {
          const chip = document.createElement('button');
          chip.type = 'button';
          chip.className = 'guide-chip';
          chip.textContent = cidr;
          chip.title = '点击复制该网段';
          chip.addEventListener('click', () => {
            navigator.clipboard?.writeText(cidr);
            showToast(`已复制 ${cidr}`);
          });
          return chip;
        })
      : [Object.assign(document.createElement('span'), {
          className: 'guide-chip muted',
          textContent: '未检测到本机网卡网段，请手动填写',
        })]));
  }

  // 同一帧内的多路推送（WS + 轮询 + 配置补拉）合并为一次渲染，
  // 且拒绝旧 generated_at 覆盖较新快照。
  let renderToken = 0;
  function scheduleRender(data) {
    if (!data || (latestRenderData?.generated_at && data.generated_at
      && data.generated_at < latestRenderData.generated_at)) return;
    latestRenderData = data;
    if (renderQueued) return;
    renderQueued = true;
    const token = ++renderToken;
    // rAF 与定时器双通道：窗口被遮挡/最小化时浏览器可能挂起 rAF（timer 正常），
    // 单靠 rAF 会让看板画面滞留旧数据；token + renderQueued 保证只渲染一次。
    const flush = () => {
      if (token !== renderToken || !renderQueued) return;
      renderQueued = false;
      render(latestRenderData);
    };
    requestAnimationFrame(flush);
    setTimeout(flush, 250);
  }

  let lastAuditBadgeAt = 0;
  async function refreshAuditBadge(force = false) {
    const btn = $('btn-audit');
    if (!btn || authRequired) return;
    const now = Date.now();
    if (!force && now - lastAuditBadgeAt < 10_000) return;
    lastAuditBadgeAt = now;
    try {
      const res = await fetch('/api/audit', { cache: 'no-store' });
      if (!res.ok) return;
      const data = await res.json();
      const high = data.summary?.high || 0;
      const total = data.summary?.total || 0;
      btn.textContent = high > 0 ? `规划审计 ⚠ ${high}` : (total > 0 ? `规划审计 (${total})` : '规划审计');
      btn.classList.toggle('audit-alert', high > 0);
    } catch (_) {}
  }

  let lastCertBadgeAt = 0;
  async function refreshCertBadge(force = false) {
    const btn = $('btn-certs');
    if (!btn || authRequired) return;
    const now = Date.now();
    if (!force && now - lastCertBadgeAt < 60_000) return;
    lastCertBadgeAt = now;
    try {
      const res = await fetch('/api/certs', { cache: 'no-store' });
      if (!res.ok) return;
      const data = await res.json();
      const urgent = (data.summary?.critical || 0) + (data.summary?.expired || 0) + (data.summary?.error || 0);
      const total = data.summary?.total || 0;
      btn.textContent = urgent > 0 ? `证书监测 ⚠ ${urgent}` : (total > 0 ? `证书监测 (${total})` : '证书监测');
      btn.classList.toggle('audit-alert', urgent > 0);
    } catch (_) {}
  }

  async function fetchSnapshot() {
    const seq = ++snapshotSeq;
    try {
      const response = await fetch('/api/snapshot', { cache: 'no-store' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      // 丢弃乱序到达的旧响应，避免覆盖更新的数据
      if (seq !== snapshotSeq) return;
      setFetchError('snapshot', null);
      scheduleRender(data);
      refreshAuditBadge();
      refreshCertBadge();
    } catch (err) {
      console.error('获取快照失败:', err);
      setFetchError('snapshot', '快照请求失败');
    }
  }

  function connectWebSocket() {
    if (socket) {
      const old = socket;
      socket = null;
      old.close();
    }
    const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${scheme}//${location.host}/ws`);
    socket = ws;
    ws.onopen = () => {
      if (socket !== ws) return;
      wsReconnectDelay = 1000;
      $('live-chip').classList.remove('offline');
      $('live-text').textContent = '实时连接';
    };
    ws.onmessage = (event) => {
      if (socket !== ws) return; // 忽略已被新连接取代的旧连接推送
      try {
        const message = JSON.parse(event.data);
        if (message.type === 'snapshot') {
          // 推进序号使在飞的旧 REST 快照失效，避免覆盖更新的 WS 推送。
          snapshotSeq++;
          scheduleRender(message.data);
          refreshAuditBadge();
        }
      } catch (err) {
        console.error('解析推送消息失败:', err);
      }
    };
    ws.onclose = () => {
      if (socket !== ws) return; // 已被新连接取代，忽略旧连接的关闭事件
      $('live-chip').classList.add('offline');
      $('live-text').textContent = authRequired ? '登录已失效' : '重连中…';
      clearTimeout(reconnectTimer);
      if (authRequired) return;
      // WebSocket 握手失败（如 401 会话过期）时核对登录态，避免无意义重连
      nativeFetch('/api/auth/me', { credentials: 'same-origin' })
        .then((res) => res.json())
        .then((data) => { if (data.needs_setup || !data.authenticated) showAuth(data); })
        .catch(() => {});
      // 指数退避 + 抖动，避免服务端故障时每 3 秒固定重试风暴。
      const delay = wsReconnectDelay + Math.floor(Math.random() * 400);
      wsReconnectDelay = Math.min(wsReconnectDelay * 2, 30_000);
      reconnectTimer = setTimeout(connectWebSocket, delay);
    };
    // 闭包引用本实例：若旧连接的 error 在新连接建立后才触发，
    // 直接读全局 socket 会误关新连接（或在已置 null 时抛异常）。
    ws.onerror = () => ws.close();
  }

  function fillConfigForm(config) {
    const form = $('config-form');
    form.elements.subnets.value = (config.subnets || []).join(', ');
    form.elements.exclude_ips.value = (config.exclude_ips || []).join(', ');
    form.elements.scan_interval_secs.value = config.scan_interval_secs;
    form.elements.tcp_timeout_ms.value = config.tcp_timeout_ms;
    form.elements.icmp_timeout_ms.value = config.icmp_timeout_ms;
    form.elements.concurrency.value = config.concurrency;
    form.elements.offline_threshold.value = config.offline_threshold;
    form.elements.ports.value = (config.ports || []).join(',');
    form.elements.enable_icmp.checked = config.enable_icmp;
    form.elements.enable_tcp.checked = config.enable_tcp;
    form.elements.enable_arp.checked = config.enable_arp;
    form.elements.enable_arp_probe.checked = !!config.enable_arp_probe;
    form.elements.arp_probe_mark_online.checked = !!config.arp_probe_mark_online;
    form.elements.arp_probe_timeout_ms.value = config.arp_probe_timeout_ms ?? 350;
    form.elements.fast_offline_confirm.checked = config.fast_offline_confirm !== false;
    form.elements.offline_check_secs.value = config.offline_check_secs ?? 2;
    form.elements.enable_service_probe.checked = config.enable_service_probe !== false;
    form.elements.access_window_minutes.value = config.access_window_minutes ?? 1440;
    form.elements.lan_online_rate_min.value = Math.round((config.lan_online_rate_min ?? 0.9) * 100);
    form.elements.short_session_secs.value = config.short_session_secs ?? 600;
    form.elements.wifi_min_online_events.value = config.wifi_min_online_events ?? 3;
    form.elements.wifi_min_short_sessions.value = config.wifi_min_short_sessions ?? 3;
    form.elements.trend_hours.value = config.trend_hours;
    form.elements.history_retention_days.value = config.history_retention_days;
    setConfigDirty(false);
  }

  async function openConfig() {
    // 首帧快照未就绪前不得打开空表单，否则提交空网段会静默停止监控。
    if (!snapshot) await fetchSnapshot();
    const submit = $('config-form').querySelector('[type="submit"]');
    if (!snapshot) {
      $('config-msg').style.color = 'var(--red)';
      $('config-msg').textContent = '数据尚未就绪，请稍后重试';
      submit.disabled = true;
      return;
    }
    submit.disabled = false;
    fillConfigForm(snapshot.config);
    const detected = rawSnapshot?.scan?.detected_subnets || [];
    $('detected-subnets').textContent = detected.length
      ? `本机网卡网段（仅供参考，不会自动启用）：${detected.join('、')}`
      : '未检测到本机网卡网段，请手动填写 CIDR。';
    $('config-msg').textContent = '';
    $('grid-tooltip').hidden = true;
    if (!syncOverlayState()) lastFocused = document.activeElement;
    $('config-overlay').hidden = false;
    syncOverlayState();
    $('config-form').elements.subnets.focus();
  }

  async function saveConfig(event) {
    event.preventDefault();
    const form = $('config-form');
    const values = new FormData(form);
    const splitList = (text) => String(text || '').split(',').map((item) => item.trim()).filter(Boolean);
    const payload = {
      subnets: splitList(values.get('subnets')),
      exclude_ips: splitList(values.get('exclude_ips')),
      scan_interval_secs: Number(values.get('scan_interval_secs')),
      tcp_timeout_ms: Number(values.get('tcp_timeout_ms')),
      icmp_timeout_ms: Number(values.get('icmp_timeout_ms')),
      concurrency: Number(values.get('concurrency')),
      offline_threshold: Number(values.get('offline_threshold')),
      trend_hours: Number(values.get('trend_hours')),
      history_retention_days: Number(values.get('history_retention_days')),
      ports: String(values.get('ports')).split(',').map((p) => Number(p.trim())).filter((p) => p > 0 && p <= 65535),
      enable_icmp: values.has('enable_icmp'),
      enable_tcp: values.has('enable_tcp'),
      enable_arp: values.has('enable_arp'),
      enable_arp_probe: values.has('enable_arp_probe'),
      arp_probe_mark_online: values.has('arp_probe_mark_online'),
      arp_probe_timeout_ms: Number(values.get('arp_probe_timeout_ms')),
      fast_offline_confirm: values.has('fast_offline_confirm'),
      offline_check_secs: Number(values.get('offline_check_secs')),
      enable_service_probe: values.has('enable_service_probe'),
      access_window_minutes: Number(values.get('access_window_minutes')),
      lan_online_rate_min: Number(values.get('lan_online_rate_min')) / 100,
      short_session_secs: Number(values.get('short_session_secs')),
      wifi_min_online_events: Number(values.get('wifi_min_online_events')),
      wifi_min_short_sessions: Number(values.get('wifi_min_short_sessions')),
    };
    try {
      const response = await fetch('/api/config', {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || '保存失败');
      setConfigDirty(false);
      $('config-msg').style.color = 'var(--green)';
      $('config-msg').textContent = result.message;
      // 保存成功后直接关闭参数抽屉，无需二次点击；结果通过短暂提示展示。
      closeOverlay('config-overlay');
      showToast(result.message);
      await fetchSnapshot();
      // 后端已立即触发扫描；短时间内补拉几次，确保 WebSocket 断开时 UI 也能及时刷新。
      for (const delay of [600, 1600, 3200]) {
        trackTimer(() => {
          if (!authRequired) {
            fetchSnapshot();
            fetchAccess();
          }
        }, delay);
      }
    } catch (err) {
      $('config-msg').style.color = 'var(--red)';
      $('config-msg').textContent = err.message;
    }
  }

  async function triggerScan() {
    const button = $('btn-scan');
    button.disabled = true;
    button.textContent = '扫描中…';
    try {
      const response = await fetch('/api/scan');
      if (!response.ok && response.status !== 401) {
        console.error(`触发扫描失败: HTTP ${response.status}`);
      }
    } catch (err) { console.error(err); }
    trackTimer(() => { button.disabled = false; button.textContent = '立即扫描'; }, 1200);
  }

  function fetchOccupancy() {
    // 用递增序号丢弃过期响应：切换时间范围时，慢的旧请求晚到
    // 不得覆盖新选择的结果。
    const seq = ++occupancySeq;
    const params = new URLSearchParams({
      minutes: $('occ-range').value,
      bucket: $('occ-bucket').value,
    });
    if (currentDomain !== 'all') params.set('subnet', currentDomain);
    $('occ-summary').classList.add('loading');
    fetch(`/api/occupancy?${params}`, { cache: 'no-store' })
      .then((response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then((data) => {
        if (seq !== occupancySeq) return;
        setFetchError('occupancy', null);
        occupancy = data;
        renderOccupancy();
      })
      .catch((err) => {
        console.error('获取占用图失败:', err);
        setFetchError('occupancy', '占用图请求失败');
      })
      .finally(() => { if (seq === occupancySeq) $('occ-summary').classList.remove('loading'); });
  }

  function filteredOccupancyRows() {
    if (!occupancy) return [];
    const filter = document.querySelector('.occ-chip.active')?.dataset.filter || 'all';
    return occupancy.rows.filter((row) => {
      if (filter === 'online') return row.current_online;
      if (filter === 'offline') return !row.current_online;
      if (filter === 'all') return true;
      return quadrantOf(row).key === filter;
    });
  }

  function renderOccupancy(filterOnly = false) {
    if (!occupancy) return;
    const rows = filteredOccupancyRows();
    const s = occupancy.summary || {};
    if (!filterOnly) {
      const last = (occupancy.bucket_online || []).length - 1;
      $('occ-summary').innerHTML = `
        <div><span>IP 总数</span><b>${esc(num(s.ip_count))}</b></div>
        <div><span>当前在线</span><b class="green">${esc(num(s.online_now))}</b></div>
        <div><span>当前离线</span><b class="red">${esc(num(s.offline_now))}</b></div>
        <div><span>完全在线 IP</span><b>${esc(num(s.full_online_count))}</b></div>
        <div><span>长期在线 IP</span><b>${esc(num(s.long_online_count))}</b></div>
        <div><span>上线 / 下线次数</span><b>${esc(num(s.total_up))} / ${esc(num(s.total_down))}</b></div>
        <div><span>末桶在线 / 离线</span><b>${last >= 0 ? esc(num(occupancy.bucket_online[last])) : 0} / ${last >= 0 ? esc(num(occupancy.bucket_offline[last])) : 0}</b></div>`;
      $('occ-domain-label').textContent = `域：${occupancy.subnet}`;
    }
    // 芯片筛选仅替换 series.data，不重建整张散点图骨架。
    const points = rows.map((row) => {
      const band = row.current_online ? 1 : 0;
      return {
        value: [Number(occupancyRate(row).toFixed(2)), band + bandJitter(row.ip)],
        ip: row.ip,
        row,
        itemStyle: { color: quadrantOf(row).color },
      };
    });
    // merge 模式下 title:{} 不会清除既有 text，必须显式 show:false。
    const titleOpt = rows.length ? { show: false, text: '' } : {
      show: true,
      text: '没有匹配的 IP', left: 'center', top: 'middle',
      textStyle: { color: '#8c9ab4', fontSize: 13, fontWeight: 'normal' },
    };
    const base = {
      aria: chartAria,
      animation: false,
      grid: { left: 78, right: 28, top: 22, bottom: 52 },
      title: titleOpt,
      tooltip: {
        ...tooltipStyle,
        formatter: (p) => {
          const row = p.data?.row;
          if (!row) return '';
          const quad = quadrantOf(row);
          const rate = occupancyRate(row);
          const recent = (snapshot?.recent_events || [])
            .filter((event) => event.ip === row.ip)
            .sort((a, b) => num(b.ts) - num(a.ts))
            .slice(0, 3)
            .map((event) => `${fmtTime(event.ts)} ${event.kind === 'online' ? '上线' : '离线'}`)
            .join(' · ');
          return `
            <b class="mono">${esc(row.ip)}</b> <span class="q-${esc(quad.key)}">${quad.label}</span><br/>
            主机名：${esc(row.hostname || '--')}<br/>
            MAC：${esc(row.mac || '--')}<br/>
            在线率：<b>${rate.toFixed(1)}%</b>（${esc(num(row.online_buckets))}/${esc(num(row.known_buckets))} 已知桶 / 共 ${esc((occupancy.buckets || []).length)} 桶）<br/>
            当前状态：${row.current_online ? '在线' : '离线'}<br/>
            累计在线：${esc(fmtDuration(row.total_online_ms))}<br/>
            最近状态：${esc(recent || '暂无')}`;
        },
      },
      xAxis: {
        type: 'value', min: 0, max: 100, interval: 20,
        name: '所选时段在线率', nameLocation: 'middle', nameGap: 30,
        nameTextStyle: { color: '#8c9ab4', fontSize: 11 },
        ...axisStyle,
        axisLabel: { ...axisLabel(), formatter: '{value}%' },
      },
      yAxis: {
        type: 'value', min: -0.5, max: 1.5, interval: 1,
        ...axisStyle,
        axisLabel: { ...axisLabel(), formatter: (v) => (v === 1 ? '当前在线' : v === 0 ? '当前离线' : '') },
      },
      series: [{
        type: 'scatter', data: points,
        symbolSize: (val, params) => 10 + Math.min(9, Math.round(num(params.data?.row?.known_buckets) / 6)),
        itemStyle: { borderColor: 'rgba(11,16,32,.9)', borderWidth: 1, opacity: .92 },
        emphasis: { itemStyle: { borderColor: '#fff', borderWidth: 2, opacity: 1 }, scale: 1.35 },
        markArea: occMarkArea,
        markLine: occMarkLine,
      }],
    };
    if (filterOnly && charts.occupancy.getOption().series?.length) {
      charts.occupancy.setOption({ title: titleOpt, series: [base.series[0]] }, chartUpdate);
    } else {
      charts.occupancy.resize();
      charts.occupancy.setOption(base, chartUpdate);
    }
  }

  function fetchAccess() {
    const seq = ++accessSeq;
    const params = new URLSearchParams({ minutes: $('access-range').value });
    if (currentDomain !== 'all') params.set('subnet', currentDomain);
    $('access-list').classList.add('loading');
    fetch(`/api/access?${params}`, { cache: 'no-store' })
      .then((response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then((data) => {
        if (seq !== accessSeq) return;
        setFetchError('access', null);
        access = data;
        const changed = renderAccess();
        if (changed && snapshot) {
          renderTable(snapshot);
          renderGrid(snapshot);
          if (selectedIp && !$('detail-overlay').hidden) {
            const device = rawSnapshot?.devices.find((d) => d.ip === selectedIp);
            if (device) {
              const merged = mergeEvents(detailHistory.get(selectedIp) || [], snapshot.recent_events, selectedIp);
              detailHistory.set(selectedIp, merged);
              renderDetail(device, merged);
            } else {
              closeOverlay('detail-overlay');
            }
          }
        }
      })
      .catch((err) => {
        console.error('获取接入分类失败:', err);
        setFetchError('access', '接入分类请求失败');
      })
      .finally(() => { if (seq === accessSeq) $('access-list').classList.remove('loading'); });
  }

  function renderAccess() {
    if (!access) return false;
    const th = access.thresholds || {};
    const unknown = Math.max(0, (access.by_mac ? Object.keys(access.by_mac).length : 0) - num(access.lan_count) - num(access.wifi_count));
    const items = Object.values(access.by_mac || {}).sort((a, b) => {
      const order = { wifi: 0, lan: 1, unknown: 2 };
      return (order[a.kind] ?? 3) - (order[b.kind] ?? 3)
        || num(b.online_events) - num(a.online_events)
        || String(a.mac).localeCompare(String(b.mac));
    });
    const sig = JSON.stringify([access.window_label, access.thresholds, access.lan_count, access.wifi_count, items.map((i) => [i.mac, i.kind, i.online_events, i.reason])]);
    if (sig === lastAccessSignature) return false;
    lastAccessSignature = sig;
    $('access-summary').innerHTML = `
      <div><span>统计窗口</span><b>${esc(access.window_label || '最近 24 小时')}</b></div>
      <div><span>LAN 接入</span><b class="green">${esc(num(access.lan_count))}</b></div>
      <div><span>疑似 WiFi 接入</span><b class="amber">${esc(num(access.wifi_count))}</b></div>
      <div><span>样本不足</span><b>${esc(unknown)}</b></div>`;
    const box = $('access-list');
    const scroll = box.scrollTop;
    if (!items.length) {
      box.innerHTML = '<div class="empty">所选窗口内暂无带 MAC 的使用区间记录</div>';
    } else {
      box.innerHTML = items.map((info) => `
        <div class="access-item" data-mac="${esc(info.mac)}" data-ip="${esc((info.ips || [])[0] || '')}">
          <div class="access-item-top">
            <span class="mono">${esc(info.mac)}</span>
            <span class="access-badge ${esc(info.kind)}">${esc(ACCESS_LABELS[info.kind] || info.kind)}</span>
          </div>
          <div class="access-item-meta">
            <span>IP <b>${esc((info.ips || []).join(', ') || '--')}</b></span>
            <span>在线率 <b>${esc(pct(info.online_rate))}</b></span>
            <span>上线 <b>${esc(num(info.online_events))}</b> 次</span>
            <span>短会话 <b>${esc(num(info.short_sessions))}</b> 次</span>
          </div>
          <div class="access-item-reason">${esc(info.reason)}</div>
        </div>`).join('');
    }
    box.scrollTop = scroll;
    const shortMin = Math.round(num(th.short_session_secs, 600) / 60);
    $('access-foot').innerHTML =
      `<b>判定口径（${esc(access.window_label || '最近 24 小时')}滚动窗口，按同一 MAC 合并在线区间）：</b>` +
      `LAN = 在线率 ≥ <code>${Math.round(num(th.lan_online_rate_min, 0.9) * 100)}%</code>；` +
      `疑似 WiFi = 未达 LAN 阈值且上线 ≥ <code>${esc(num(th.wifi_min_online_events, 3))}</code> 次` +
      ` 或单次短于 <code>${esc(shortMin)}</code> 分钟的会话 ≥ <code>${esc(num(th.wifi_min_short_sessions, 3))}</code> 次；` +
      `其余为样本不足。可在「参数设置」调整窗口（30 分钟 / 1 小时 / 24 小时 / 7 天）与阈值。`;
    return true;
  }

  function segmentsFor(device, events, now) {
    const sorted = events
      .filter((event) => event.ip === device.ip)
      .sort((a, b) => a.ts - b.ts);
    const segments = [];
    let start = null;
    for (const event of sorted) {
      if (event.kind === 'online' && start === null) start = event.ts;
      else if (event.kind === 'offline' && start !== null) {
        segments.push([start, event.ts, 0]);
        start = null;
      }
    }
    if (start !== null) segments.push([start, now, 0]);
    if (!segments.length && device.online) segments.push([device.first_seen, now, 0]);
    return segments;
  }

  function renderDetail(device, allEvents) {
    const history = [...(allEvents || [])].sort((a, b) => num(b.ts) - num(a.ts));
    const now = Date.now();
    $('detail-title').textContent = device.ip;
    $('detail-sub').textContent = [
      device.hostname ? `主机名 ${device.hostname}` : null,
      device.mac ? `MAC ${device.mac}` : null,
      `首次发现 ${fmtDateTime(device.first_seen)}`,
    ].filter(Boolean).join(' · ');
    $('detail-stats').innerHTML = `
      <div><span>当前状态</span><b class="${device.online ? 'green' : 'red'}">${device.online ? '在线' : '离线'}</b></div>
      <div><span>累计在线</span><b>${esc(fmtDuration(device.total_online_ms))}</b></div>
      <div><span>可用率</span><b>${esc(pct(device.availability))}</b></div>
      <div><span>上线次数 / 最近延迟</span><b>${esc(num(device.sessions))} / ${esc(fmtLatency(device.latency_ms))}</b></div>`;
    const accessInfo = accessInfoForMac(device.mac);
    const extra = [
      device.vendor ? `厂商：<b>${esc(device.vendor)}</b>` : null,
      device.plan_status && device.plan_status !== 'unplanned'
        ? `规划状态：<b>${esc({ assigned: '已分配', reserved: '保留', disabled: '禁用' }[device.plan_status] || device.plan_status)}</b>` : null,
      device.method ? `探测方式：<b>${esc(({ icmp: 'ICMP', tcp: 'TCP', arp: '主动 ARP' })[device.method] || device.method)}</b>` : null,
      accessInfo ? `接入类型：<b>${esc(ACCESS_LABELS[accessInfo.kind] || accessInfo.kind)}</b>（${esc(accessInfo.reason)}）` : null,
      device.open_ports?.length ? `开放端口：<b>${esc(device.open_ports.join(', '))}</b>` : null,
      device.service_info ? `服务探查：<b>${esc(device.service_info)}</b>` : null,
    ].filter(Boolean).join('　');
    let extraEl = $('detail-extra');
    if (extra) {
      if (!extraEl) {
        $('detail-stats').insertAdjacentHTML('afterend', '<p class="detail-extra" id="detail-extra"></p>');
        extraEl = $('detail-extra');
      }
      extraEl.innerHTML = extra;
    } else if (extraEl) {
      extraEl.remove();
    }
    const historyBox = $('detail-history');
    const historySig = `${device.ip}|${history.map((event) => `${event.ts}|${event.kind}`).join(';')}`;
    if (historyBox.dataset.sig !== historySig) {
      const scroll = historyBox.scrollTop;
      historyBox.dataset.sig = historySig;
      historyBox.innerHTML = history.length ? history.map((event) => `
        <div class="detail-row">
          <span class="t">${esc(fmtFullTime(event.ts))}</span>
          <span class="event-badge ${event.kind === 'online' ? 'on' : 'off'}">${event.kind === 'online' ? '上线' : '离线'}</span>
          <span class="mono">${event.kind === 'online' ? esc(fmtLatency(event.latency_ms)) : ''}</span>
        </div>`).join('') : '<div class="empty">暂无历史记录</div>';
      historyBox.scrollTop = scroll;
    }

    const segments = segmentsFor(device, history, now);
    ensureDeviceChart();
    const chartSig = `${device.ip}|${Math.floor(now / 60_000)}|${segments.map((s) => `${s[0]}:${s[1]}`).join(';')}`;
    if (!chartUnchanged(charts.device, chartSig)) {
      charts.device.setOption({
      aria: chartAria,
      animation: false,
      grid: { left: 24, right: 18, top: 16, bottom: 28 },
      tooltip: { ...tooltipStyle, formatter: (p) => `${fmtDateTime(p.value[0])} → ${fmtDateTime(p.value[1])}<br/>持续 ${fmtDuration(p.value[1] - p.value[0])}` },
      xAxis: { type: 'time', ...axisStyle, axisLabel: { ...axisLabel(), formatter: (v) => fmtDateTime(v) } },
      yAxis: { type: 'category', data: ['在线'], show: false },
      series: [{
        type: 'custom', data: segments,
        renderItem: (params, api) => {
          const start = api.coord([api.value(0), 0]);
          const end = api.coord([api.value(1), 0]);
          return {
            type: 'rect',
            shape: { x: start[0], y: start[1] - 10, width: Math.max(end[0] - start[0], 2), height: 20 },
            style: { fill: '#2fe0a6' },
          };
        },
      }],
    }, chartUpdate);
    }
  }

  function renderUsage(rows) {
    const box = $('detail-usage');
    if (!box) return;
    if (!rows.length) {
      box.innerHTML = '<div class="empty">暂无使用区间记录</div>';
      return;
    }
    box.innerHTML = rows.map((usage) => {
      const end = usage.end_ts
        ? esc(fmtFullTime(usage.end_ts))
        : '<span class="green">进行中</span>';
      const span = fmtDuration((usage.end_ts || Date.now()) - usage.start_ts);
      return `
        <div class="detail-row">
          <span class="t">${esc(fmtFullTime(usage.start_ts))} → ${end}</span>
          <span class="mono">${esc(usage.mac || '--')}</span>
          <span>${esc(span)}</span>
        </div>`;
    }).join('');
  }

  async function openDetail(device) {
    selectedIp = device.ip;
    $('grid-tooltip').hidden = true;
    if (!syncOverlayState()) lastFocused = document.activeElement;
    $('detail-overlay').hidden = false;
    syncOverlayState();
    const warn = $('detail-binding-warning');
    if (warn) {
      warn.hidden = !device.binding_warning;
      warn.textContent = device.binding_warning || '';
    }
    $('detail-overlay').querySelector('.icon-btn')?.focus();
    ensureDeviceChart();
    renderDetail(device, detailHistory.get(device.ip) || mergeEvents([], snapshot?.recent_events, device.ip));
    $('detail-usage').innerHTML = '<div class="empty">加载中…</div>';
    try {
      const [historyResponse, usageResponse] = await Promise.all([
        fetch(`/api/devices/${encodeURIComponent(device.ip)}/history?limit=500`),
        fetch(`/api/devices/${encodeURIComponent(device.ip)}/usage?limit=200`),
      ]);
      const history = await historyResponse.json();
      const usage = await usageResponse.json();
      // 期间用户已切换到其它设备时，丢弃本次慢响应，避免详情被改回旧设备
      if (selectedIp !== device.ip) return;
      if (historyResponse.ok) {
        const events = history.events || [];
        detailHistory.set(device.ip, events);
        const fresh = rawSnapshot?.devices.find((d) => d.ip === device.ip) || device;
        renderDetail(fresh, events);
      }
      if (usageResponse.ok) renderUsage(usage.usage || []);
      setFetchError('detail', null);
    } catch (err) {
      console.error('获取历史或使用区间失败:', err);
      $('detail-usage').innerHTML = '<div class="empty">加载失败，请关闭详情后重试</div>';
      setFetchError('detail', '详情请求失败');
    }
  }

  function bindEvents() {
    $('btn-config').addEventListener('click', openConfig);
    $('btn-scan').addEventListener('click', triggerScan);
    $('config-form').addEventListener('submit', saveConfig);
    $('search').addEventListener('input', () => snapshot && renderTable(snapshot));
    $('filter-status').addEventListener('change', () => snapshot && renderTable(snapshot));
    $('grid-cols').addEventListener('change', () => snapshot && renderGrid(snapshot));
    $('grid-filter').addEventListener('change', () => snapshot && renderGrid(snapshot));
    $('grid-labels').addEventListener('change', () => snapshot && renderGrid(snapshot));
    const grid = $('ip-grid');
    grid.addEventListener('mouseover', (event) => {
      const cell = event.target.closest('.slot');
      if (!cell?._slot) return;
      const tip = $('grid-tooltip');
      tip.dataset.ip = cell._slot.ip;
      tip.dataset.domain = cell._domain.name;
      tip.innerHTML = gridTooltipHtml(cell._slot, cell._domain);
      tip.hidden = false;
      positionGridTooltip(event);
    });
    grid.addEventListener('mousemove', positionGridTooltip);
    grid.addEventListener('mouseleave', () => { $('grid-tooltip').hidden = true; });
    // fixed tooltip 不随滚动移动，任何滚动立即隐藏，避免指向错误格子。
    window.addEventListener('scroll', () => { $('grid-tooltip').hidden = true; }, true);
    grid.addEventListener('click', (event) => {
      const cell = event.target.closest('.slot');
      if (!cell?._slot) return;
      // 开启「点击格子编辑备注」或 Alt+点击时，直接打开该 IP 的备注/绑定快速编辑。
      if ($('grid-quick-edit').checked || event.altKey) {
        window.LabelsUI?.open(cell._slot.ip);
        return;
      }
      if (!cell._slot.discovered) return;
      const device = snapshot?.devices.find((d) => d.ip === cell._slot.ip);
      if (device) openDetail(device);
    });
    $('btn-detail-label').addEventListener('click', () => {
      if (selectedIp) window.LabelsUI?.open(selectedIp);
    });
    $('btn-device-list').addEventListener('click', () => {
      const body = $('device-list-body');
      const button = $('btn-device-list');
      const expanded = !body.hidden;
      body.hidden = expanded;
      button.textContent = expanded ? '展开清单' : '收起清单';
      button.setAttribute('aria-expanded', String(!expanded));
      if (!expanded && lastTableData) renderTable(lastTableData);
    });
    // 表头点击 / 键盘排序
    const sortBy = (th) => {
      const key = th.dataset.sort;
      sortState = { key, dir: sortState.key === key ? -sortState.dir : 1 };
      document.querySelectorAll('.table-wrap th[data-sort]').forEach((item) => {
        item.removeAttribute('aria-sort');
      });
      th.setAttribute('aria-sort', sortState.dir > 0 ? 'ascending' : 'descending');
      if (lastTableData) renderTable(lastTableData);
    };
    document.querySelectorAll('.table-wrap th[data-sort]').forEach((th) => {
      th.addEventListener('click', () => sortBy(th));
      th.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        event.preventDefault();
        sortBy(th);
      });
    });
    $('domain-select').addEventListener('change', (event) => {
      currentDomain = event.target.value;
      lastDomainKey = null;
      lastAccessSignature = '';
      if (rawSnapshot) render(rawSnapshot);
      fetchOccupancy();
      fetchAccess();
    });
    document.querySelectorAll('.occ-chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        document.querySelectorAll('.occ-chip').forEach((item) => item.classList.remove('active'));
        chip.classList.add('active');
        renderOccupancy(true);
      });
    });
    $('occ-bucket').addEventListener('change', fetchOccupancy);
    $('occ-range').addEventListener('change', fetchOccupancy);
    $('occ-refresh').addEventListener('click', fetchOccupancy);
    $('access-range').addEventListener('change', fetchAccess);
    $('access-refresh').addEventListener('click', fetchAccess);
    $('access-list').addEventListener('click', (event) => {
      const item = event.target.closest('.access-item');
      if (!item?.dataset.ip) return;
      const device = snapshot?.devices.find((d) => d.ip === item.dataset.ip)
        || rawSnapshot?.devices.find((d) => d.ip === item.dataset.ip);
      if (device) openDetail(device);
    });
    $('device-tbody').addEventListener('click', (event) => {
      const row = event.target.closest('tr[data-ip]');
      if (!row) return;
      const device = snapshot?.devices.find((d) => d.ip === row.dataset.ip);
      if (device) openDetail(device);
    });
    // 参数表单任意修改即标记未保存，关闭抽屉（✕ / 取消 / 遮罩 / Esc）时须二次确认，
    // 避免误点或误按 Esc 丢失编辑内容。
    const markDirty = () => {
      if (configDirty) return;
      setConfigDirty(true);
      $('config-msg').style.color = 'var(--amber)';
      $('config-msg').textContent = '有未保存的修改，关闭前将提示确认；请点击「保存并关闭」生效。';
    };
    $('config-form').addEventListener('input', markDirty);
    $('config-form').addEventListener('change', markDirty);
    if (window.LabelsUI) {
      window.LabelsUI.init(() => {
        fetchSnapshot();
        fetchAccess();
        refreshAuditBadge();
      });
    }
    if (window.AuditUI) {
      window.AuditUI.init(() => {
        fetchSnapshot();
        fetchAccess();
        refreshAuditBadge();
      });
    }
    if (window.CertUI) {
      window.CertUI.init(() => {
        refreshCertBadge(true);
      });
    }
    document.querySelectorAll('[data-close]').forEach((button) => {
      button.addEventListener('click', () => closeOverlay(button.dataset.close));
    });
    document.querySelectorAll('.overlay').forEach((overlay) => {
      overlay.addEventListener('click', (event) => {
        if (event.target === overlay && overlay.id !== 'auth-overlay') closeOverlay(overlay.id);
      });
    });
    document.addEventListener('keydown', (event) => {
      // 弹窗内 Tab 焦点陷阱，防止穿透到背景控件。
      // labels/audit 自带同构陷阱（供 /wall 使用）：已处理过的 Tab 不再重复跳动焦点。
      if (event.key === 'Tab') {
        if (event.defaultPrevented) return;
        const overlay = ['cert-overlay', 'audit-overlay', 'labels-overlay', 'detail-overlay', 'config-overlay']
          .map((id) => $(id)).find((o) => o && !o.hidden)
          || (!$('auth-overlay').hidden ? $('auth-overlay') : null);
        if (overlay) {
          const items = [...overlay.querySelectorAll(
            'button:not([disabled]), input:not([disabled]), select:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
          )].filter((el) => el.offsetParent !== null);
          if (items.length) {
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
        }
        return;
      }
      if (event.key !== 'Escape' || authRequired || event.defaultPrevented) return;
      // 只关闭最上层可见弹窗，不误伤正在编辑的配置抽屉或登录覆盖层。
      const topmost = ['cert-overlay', 'audit-overlay', 'labels-overlay', 'detail-overlay', 'config-overlay'].find((id) => {
        const el = $(id);
        return el && !el.hidden;
      });
      if (topmost === 'cert-overlay' && window.CertUI) window.CertUI.close();
      else if (topmost === 'audit-overlay' && window.AuditUI) window.AuditUI.close();
      else if (topmost === 'labels-overlay' && window.LabelsUI) window.LabelsUI.close();
      else if (topmost) closeOverlay(topmost);
    });
  }

  function closeOverlay(id) {
    if (id === 'cert-overlay' && window.CertUI) return window.CertUI.close();
    if (id === 'audit-overlay' && window.AuditUI) return window.AuditUI.close();
    if (id === 'labels-overlay' && window.LabelsUI) return window.LabelsUI.close();
    const overlay = $(id);
    if (!overlay || overlay.hidden) return;
    if (id === 'config-overlay' && configDirty) {
      if (!window.confirm('参数设置存在未保存的修改，确定放弃修改并关闭吗？')) return;
      setConfigDirty(false);
    }
    overlay.hidden = true;
    $('grid-tooltip').hidden = true;
    if (id === 'detail-overlay') {
      if (selectedIp) detailHistory.delete(selectedIp);
      selectedIp = null;
      setFetchError('detail', null);
    }
    if (!syncOverlayState() && lastFocused?.isConnected) lastFocused.focus();
  }

  function showAuth(status) {
    authRequired = true;
    clearTrackedTimers();
    clearTimeout(reconnectTimer);
    clearInterval(pollTimer);
    clearInterval(occTimer);
    if (socket) {
      const old = socket;
      socket = null;
      old.close();
    }
    // 会话失效时强制关闭所有业务弹窗（跳过未保存确认），避免弹窗遮挡登录层。
    setConfigDirty(false);
    if (window.LabelsUI) window.LabelsUI.close(true);
    if (window.AuditUI) window.AuditUI.close(true);
    if (window.CertUI) window.CertUI.close();
    for (const id of ['config-overlay', 'detail-overlay']) {
      const el = $(id);
      if (el) el.hidden = true;
    }
    $('grid-tooltip').hidden = true;
    $('config-msg').textContent = '';
    $('config-msg').classList.remove('error');
    detailHistory.clear();
    fetchErrors.clear();
    setFetchError('snapshot', null);
    const fetchBox = $('fetch-error');
    if (fetchBox) { fetchBox.hidden = true; fetchBox.textContent = ''; }
    $('auth-overlay').hidden = false;
    syncOverlayState();
    $('auth-user').hidden = true;
    $('btn-logout').hidden = true;
    const needToken = !!status.setup_token_required;
    $('setup-panel').hidden = !status.needs_setup;
    $('login-panel').hidden = !!status.needs_setup;
    $('setup-token-row').hidden = !needToken;
    $('setup-token').required = needToken;
    $('setup-error').textContent = '';
    $('login-error').textContent = '';
    $('setup-error').classList.remove('error');
    $('login-error').classList.remove('error');
    if (status.needs_setup) $('setup-user').focus();
    else $('login-user').focus();
  }

  function startApp(username) {
    authRequired = false;
    clearTrackedTimers();
    wsReconnectDelay = 1000;
    // 清掉 showAuth/扫描中定时器被取消后残留的按钮状态。
    $('btn-scan').disabled = false;
    $('btn-scan').textContent = '立即扫描';
    $('auth-overlay').hidden = true;
    $('auth-user').hidden = false;
    $('auth-user').textContent = username || '管理员';
    $('btn-logout').hidden = false;
    syncOverlayState();
    if (!appStarted) {
      appStarted = true;
      initCharts();
      bindEvents();
    }
    fetchSnapshot().then(() => { fetchOccupancy(); fetchAccess(); });
    connectWebSocket();
    clearInterval(pollTimer);
    clearInterval(occTimer);
    pollTimer = setInterval(() => {
      if (!socket || socket.readyState !== WebSocket.OPEN) fetchSnapshot();
    }, 5000);
    occTimer = setInterval(() => { fetchOccupancy(); fetchAccess(); }, 60_000);
  }

  async function postAuth(path, body) {
    const res = await nativeFetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    let data = {};
    try { data = await res.json(); } catch (_) {}
    return { ok: res.ok, data };
  }

  function bindAuthEvents() {
    $('setup-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const err = $('setup-error');
      const username = $('setup-user').value.trim();
      const password = $('setup-pass').value;
      err.classList.add('error');
      if (password !== $('setup-pass2').value) {
        err.textContent = '两次输入的密码不一致';
        return;
      }
      const result = await postAuth('/api/setup', {
        username,
        password,
        setup_token: $('setup-token').value.trim() || undefined,
      });
      if (!result.ok) {
        err.textContent = result.data.error || '创建失败，请检查账号和密码要求';
        return;
      }
      $('setup-pass').value = '';
      $('setup-pass2').value = '';
      err.textContent = '';
      err.classList.remove('error');
      startApp(result.data.username);
    });
    $('login-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const err = $('login-error');
      err.classList.add('error');
      const result = await postAuth('/api/login', {
        username: $('login-user').value.trim(),
        password: $('login-pass').value,
      });
      if (!result.ok) {
        err.textContent = result.data.error || '登录失败';
        return;
      }
      $('login-pass').value = '';
      err.textContent = '';
      err.classList.remove('error');
      startApp(result.data.username);
    });
    $('btn-logout').addEventListener('click', async () => {
      try {
        const result = await postAuth('/api/logout', {});
        if (!result.ok) {
          // 注销失败（如会话已失效）时不阻塞，仍回到登录页
          console.error('注销请求失败:', result.data);
        }
      } catch (err) {
        console.error('注销请求网络异常:', err);
      } finally {
        location.reload();
      }
    });
  }

  // 统一拦截未认证响应；登录/引导接口自身的错误由表单展示。
  window.fetch = async (input, init) => {
    const res = await nativeFetch(input, init);
    const url = String(input);
    if (res.status === 401 && url.startsWith('/api/')
      && !['/api/auth/me', '/api/setup', '/api/login', '/api/logout'].includes(url.split('?')[0])) {
      showAuth({ needs_setup: false });
    }
    return res;
  };

  bindAuthEvents();
  nativeFetch('/api/auth/me', { credentials: 'same-origin' })
    .then((res) => res.json())
    .then((status) => {
      if (status.needs_setup || !status.authenticated) showAuth(status);
      else startApp(status.username);
    })
    .catch((err) => {
      console.error('检查登录状态失败:', err);
      showAuth({ needs_setup: false });
    });
})();
