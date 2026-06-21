function percentile(sortedArr, p) {
  if (!sortedArr.length) return 0;
  const idx = (sortedArr.length - 1) * p / 100;
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return sortedArr[lo];
  return sortedArr[lo] + (sortedArr[hi] - sortedArr[lo]) * (idx - lo);
}

function formatBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(2) + ' KB';
  if (b < 1024 * 1024 * 1024) return (b / 1024 / 1024).toFixed(2) + ' MB';
  return (b / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

function formatMs(ms) {
  if (ms === null || ms === undefined) return '-';
  if (ms < 1) return (ms * 1000).toFixed(0) + ' μs';
  if (ms < 1000) return ms.toFixed(2) + ' ms';
  return (ms / 1000).toFixed(2) + ' s';
}

function pad(str, width, align = 'left') {
  const s = String(str);
  const pad = ' '.repeat(Math.max(0, width - s.length));
  return align === 'right' ? pad + s : s + pad;
}

function padCenter(str, width) {
  const s = String(str);
  const diff = width - s.length;
  if (diff <= 0) return s;
  const left = Math.floor(diff / 2);
  const right = diff - left;
  return ' '.repeat(left) + s + ' '.repeat(right);
}

function renderTable(headers, rows, colWidths) {
  const widths = colWidths || headers.map((h, i) => {
    const dataWidths = rows.map(r => String(r[i] || '').length);
    return Math.max(String(h).length, ...dataWidths, 4);
  });
  const sep = '+' + widths.map(w => '-'.repeat(w + 2)).join('+') + '+';
  const lines = [];
  lines.push(sep);
  lines.push('|' + headers.map((h, i) => ' ' + padCenter(h, widths[i]) + ' ').join('|') + '|');
  lines.push(sep);
  for (const row of rows) {
    lines.push('|' + row.map((cell, i) => {
      const align = typeof cell === 'number' ? 'right' : 'left';
      return ' ' + pad(String(cell), widths[i], align) + ' ';
    }).join('|') + '|');
  }
  lines.push(sep);
  return lines.join('\n');
}

function renderAsciiChart(data, options = {}) {
  const {
    title = '',
    height = 10,
    barChar = '█',
    width = 60
  } = options;

  if (!data.length) return '无数据';
  const labels = data.map(d => d.label);
  const values = data.map(d => d.value);
  const maxVal = Math.max(...values, 1);
  const maxLabelLen = Math.max(...labels.map(l => String(l).length), 6);
  const maxValLen = Math.max(...values.map(v => String(v).length), 4);
  const barWidth = Math.max(10, width - maxLabelLen - maxValLen - 5);

  const lines = [];
  if (title) lines.push('\n' + padCenter(title, barWidth + maxLabelLen + maxValLen + 5) + '\n');

  for (let i = 0; i < data.length; i++) {
    const barLen = Math.round((values[i] / maxVal) * barWidth);
    const bar = barChar.repeat(barLen) + ' '.repeat(barWidth - barLen);
    lines.push(`${pad(labels[i], maxLabelLen)} │${bar} ${pad(values[i], maxValLen, 'right')}`);
  }
  return lines.join('\n');
}

function bucketKey(ts, granularity) {
  const d = new Date(ts);
  if (granularity === 'hour') {
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:00`;
  } else {
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  }
}

function analyzeTraffic(entries, granularity = 'hour') {
  const buckets = new Map();

  for (const e of entries) {
    const key = bucketKey(e.timestamp, granularity);
    if (!buckets.has(key)) {
      buckets.set(key, {
        pv: 0, ips: new Set(), bytes: 0, reqTimes: [], errorCount: 0
      });
    }
    const b = buckets.get(key);
    b.pv++;
    b.ips.add(e.ip);
    b.bytes += e.bytes || 0;
    if (e.requestTime !== null) b.reqTimes.push(e.requestTime * 1000);
    if (e.status >= 400) b.errorCount++;
  }

  const sortedKeys = Array.from(buckets.keys()).sort();
  const stats = sortedKeys.map(k => {
    const b = buckets.get(k);
    const sortedTimes = [...b.reqTimes].sort((a, z) => a - z);
    return {
      period: k,
      pv: b.pv,
      uv: b.ips.size,
      bytes: b.bytes,
      bytesFormatted: formatBytes(b.bytes),
      avgReqTime: sortedTimes.length ? sortedTimes.reduce((s, v) => s + v, 0) / sortedTimes.length : null,
      p95ReqTime: percentile(sortedTimes, 95),
      errorRate: b.pv ? (b.errorCount / b.pv * 100).toFixed(2) + '%' : '0%'
    };
  });

  return {
    granularity,
    stats,
    summary: {
      totalPV: stats.reduce((s, v) => s + v.pv, 0),
      totalUV: new Set(entries.map(e => e.ip)).size,
      totalBytes: entries.reduce((s, e) => s + (e.bytes || 0), 0),
      totalBytesFormatted: formatBytes(entries.reduce((s, e) => s + (e.bytes || 0), 0)),
      avgReqTime: (() => {
        const all = entries.filter(e => e.requestTime !== null).map(e => e.requestTime * 1000);
        return all.length ? all.reduce((s, v) => s + v, 0) / all.length : null;
      })(),
      p95ReqTime: percentile(entries.filter(e => e.requestTime !== null).map(e => e.requestTime * 1000).sort((a, z) => a - z), 95)
    }
  };
}

function formatTrafficOutput(trafficResult) {
  const { stats, summary, granularity } = trafficResult;
  const lines = [];

  lines.push('\n╔══════════════════════════════════════════════════════════════╗');
  lines.push('║                    流量统计摘要                             ║');
  lines.push('╚══════════════════════════════════════════════════════════════╝');

  lines.push(renderTable(
    ['指标', '数值'],
    [
      ['总PV', summary.totalPV.toLocaleString()],
      ['总UV', summary.totalUV.toLocaleString()],
      ['总流量', summary.totalBytesFormatted],
      ['平均响应时间', formatMs(summary.avgReqTime)],
      ['P95响应时间', formatMs(summary.p95ReqTime)]
    ]
  ));

  if (stats.length <= 48) {
    lines.push('\n' + renderTable(
      ['时间', 'PV', 'UV', '流量', '平均耗时', 'P95耗时', '错误率'],
      stats.map(s => [
        s.period, s.pv.toLocaleString(), s.uv.toLocaleString(),
        s.bytesFormatted,
        formatMs(s.avgReqTime),
        formatMs(s.p95ReqTime),
        s.errorRate
      ])
    ));
  }

  lines.push('\n' + renderAsciiChart(
    stats.map(s => ({ label: s.period.slice(-5), value: s.pv })),
    { title: `PV趋势图 (按${granularity === 'hour' ? '小时' : '天'})` }
  ));

  lines.push('\n' + renderAsciiChart(
    stats.map(s => ({ label: s.period.slice(-5), value: Math.round(s.bytes / 1024) })),
    { title: `流量趋势图 (KB, 按${granularity === 'hour' ? '小时' : '天'})` }
  ));

  return lines.join('\n');
}

module.exports = {
  analyzeTraffic,
  formatTrafficOutput,
  renderTable,
  renderAsciiChart,
  formatBytes,
  formatMs,
  pad,
  percentile
};
