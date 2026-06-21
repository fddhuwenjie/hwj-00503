const { renderTable, formatMs, formatBytes } = require('./traffic');

function topK(map, k = 10) {
  return Array.from(map.entries())
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, k);
}

function analyzeHotspots(entries, options = {}) {
  const topN = options.topN || 10;

  const urlMap = new Map();
  const ipMap = new Map();
  const refererMap = new Map();
  const uaMap = new Map();
  const statusMap = new Map();
  const slowRequests = [];

  for (const e of entries) {
    if (!urlMap.has(e.url)) urlMap.set(e.url, { count: 0, bytes: 0, timeSum: 0, timeCount: 0, errorCount: 0 });
    const urlData = urlMap.get(e.url);
    urlData.count++;
    urlData.bytes += e.bytes || 0;
    if (e.requestTime !== null) { urlData.timeSum += e.requestTime * 1000; urlData.timeCount++; }
    if (e.status >= 400) urlData.errorCount++;

    if (!ipMap.has(e.ip)) ipMap.set(e.ip, { count: 0, bytes: 0, uaSet: new Set(), urlSet: new Set(), errorCount: 0 });
    const ipData = ipMap.get(e.ip);
    ipData.count++;
    ipData.bytes += e.bytes || 0;
    ipData.uaSet.add(e.ua);
    ipData.urlSet.add(e.url);
    if (e.status >= 400) ipData.errorCount++;

    if (e.referer && e.referer !== '-') {
      if (!refererMap.has(e.referer)) refererMap.set(e.referer, { count: 0 });
      refererMap.get(e.referer).count++;
    }

    if (e.ua) {
      if (!uaMap.has(e.ua)) uaMap.set(e.ua, { count: 0, ips: new Set() });
      const uaData = uaMap.get(e.ua);
      uaData.count++;
      uaData.ips.add(e.ip);
    }

    if (!statusMap.has(e.status)) statusMap.set(e.status, { count: 0, bytes: 0 });
    const statusData = statusMap.get(e.status);
    statusData.count++;
    statusData.bytes += e.bytes || 0;

    if (e.requestTime !== null && e.requestTime >= 1) {
      slowRequests.push({
        url: e.url, ip: e.ip, time: e.requestTime * 1000,
        status: e.status, method: e.method, timeStr: e.time
      });
    }
  }

  slowRequests.sort((a, b) => b.time - a.time);

  return {
    topURLs: topK(urlMap, topN).map(([url, d]) => ({
      url,
      count: d.count,
      bytes: d.bytes,
      bytesFormatted: formatBytes(d.bytes),
      avgTime: d.timeCount ? d.timeSum / d.timeCount : null,
      errorRate: (d.errorCount / d.count * 100).toFixed(1) + '%'
    })),
    topIPs: topK(ipMap, topN).map(([ip, d]) => ({
      ip,
      count: d.count,
      bytes: d.bytes,
      bytesFormatted: formatBytes(d.bytes),
      distinctUA: d.uaSet.size,
      distinctURL: d.urlSet.size,
      errorCount: d.errorCount
    })),
    topReferers: topK(refererMap, topN).map(([ref, d]) => ({ referer: ref, count: d.count })),
    topUAs: topK(uaMap, topN).map(([ua, d]) => ({
      ua: ua.length > 60 ? ua.slice(0, 57) + '...' : ua,
      count: d.count,
      distinctIP: d.ips.size
    })),
    statusDistribution: Array.from(statusMap.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([code, d]) => ({
        status: code,
        count: d.count,
        percent: (d.count / entries.length * 100).toFixed(2) + '%',
        bytes: d.bytes,
        bytesFormatted: formatBytes(d.bytes),
        category: code < 200 ? '1xx' : code < 300 ? '2xx' : code < 400 ? '3xx' : code < 500 ? '4xx' : '5xx'
      })),
    slowRequests: slowRequests.slice(0, topN)
  };
}

function formatHotspotsOutput(hotspotResult, options = {}) {
  const lines = [];
  const mode = options.mode || 'all';
  const { topURLs, topIPs, topReferers, topUAs, statusDistribution, slowRequests } = hotspotResult;

  if (mode === 'all' || mode === 'url') {
    lines.push('\n╔══════════════════════════════════════════════════════════════╗');
    lines.push('║                      TOP URL 排行                           ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
    lines.push(renderTable(
      ['排名', 'URL', '请求数', '流量', '平均耗时', '错误率'],
      topURLs.map((u, i) => [
        i + 1,
        u.url.length > 45 ? u.url.slice(0, 42) + '...' : u.url,
        u.count.toLocaleString(),
        u.bytesFormatted,
        formatMs(u.avgTime),
        u.errorRate
      ])
    ));
  }

  if (mode === 'all' || mode === 'ip') {
    lines.push('\n╔══════════════════════════════════════════════════════════════╗');
    lines.push('║                       TOP IP 排行                           ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
    lines.push(renderTable(
      ['排名', 'IP', '请求数', '流量', 'UA数', 'URL数', '错误数'],
      topIPs.map((ip, i) => [
        i + 1, ip.ip, ip.count.toLocaleString(),
        ip.bytesFormatted, ip.distinctUA, ip.distinctURL, ip.errorCount
      ])
    ));
  }

  if (mode === 'all' || mode === 'status') {
    lines.push('\n╔══════════════════════════════════════════════════════════════╗');
    lines.push('║                    状态码分布                               ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
    lines.push(renderTable(
      ['状态码', '类别', '数量', '占比', '流量'],
      statusDistribution.map(s => [
        s.status, s.category, s.count.toLocaleString(), s.percent, s.bytesFormatted
      ])
    ));
  }

  if (mode === 'all' || mode === 'slow') {
    lines.push('\n╔══════════════════════════════════════════════════════════════╗');
    lines.push('║                     慢请求排行 (>=1s)                       ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
    if (slowRequests.length) {
      lines.push(renderTable(
        ['排名', '耗时', '状态码', '方法', 'URL', 'IP'],
        slowRequests.map((r, i) => [
          i + 1, formatMs(r.time), r.status, r.method,
          r.url.length > 40 ? r.url.slice(0, 37) + '...' : r.url,
          r.ip
        ])
      ));
    } else {
      lines.push('\n无慢请求数据');
    }
  }

  if (mode === 'all' || mode === 'referer') {
    lines.push('\n╔══════════════════════════════════════════════════════════════╗');
    lines.push('║                    TOP Referer 排行                         ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
    if (topReferers.length) {
      lines.push(renderTable(
        ['排名', 'Referer', '次数'],
        topReferers.map((r, i) => [
          i + 1,
          r.referer.length > 55 ? r.referer.slice(0, 52) + '...' : r.referer,
          r.count.toLocaleString()
        ])
      ));
    } else {
      lines.push('\n无Referer数据');
    }
  }

  if (mode === 'all' || mode === 'ua') {
    lines.push('\n╔══════════════════════════════════════════════════════════════╗');
    lines.push('║                   TOP User-Agent 排行                       ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
    lines.push(renderTable(
      ['排名', 'User-Agent', '次数', 'IP数'],
      topUAs.map((u, i) => [i + 1, u.ua, u.count.toLocaleString(), u.distinctIP])
    ));
  }

  return lines.join('\n');
}

module.exports = { analyzeHotspots, formatHotspotsOutput };
