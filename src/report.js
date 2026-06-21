const fs = require('fs');
const { formatBytes, formatMs } = require('./traffic');

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildSparkline(values) {
  const blocks = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
  if (!values.length) return '';
  const max = Math.max(...values, 1);
  return values.map(v => {
    const idx = Math.min(blocks.length - 1, Math.round((v / max) * (blocks.length - 1)));
    return blocks[idx];
  }).join('');
}

function buildHtmlBarChart(values, labels, title) {
  const max = Math.max(...values, 1);
  const rows = values.map((v, i) => {
    const pct = (v / max * 100).toFixed(1);
    return `<div style="margin:4px 0">
      <span style="display:inline-block;width:100px;font-size:12px">${escapeHtml(labels[i] || '')}</span>
      <div style="display:inline-block;width:300px;background:#eee;height:18px;vertical-align:middle;position:relative">
        <div style="background:linear-gradient(90deg,#4f94d4,#7aa7e8);height:100%;width:${pct}%"></div>
      </div>
      <span style="display:inline-block;width:80px;text-align:right;font-size:12px">${v.toLocaleString()}</span>
    </div>`;
  }).join('');
  return `<div style="margin:12px 0">
    <h3 style="color:#333;margin:8px 0">${escapeHtml(title)}</h3>
    ${rows}
  </div>`;
}

function buildStatusPie(statusDist) {
  const colors = { '2xx': '#4caf50', '3xx': '#2196f3', '4xx': '#ff9800', '5xx': '#f44336', '1xx': '#9c27b0' };
  const groups = {};
  for (const s of statusDist) {
    groups[s.category] = (groups[s.category] || 0) + s.count;
  }
  const total = Object.values(groups).reduce((a, b) => a + b, 0) || 1;
  let offset = 0;
  const segs = Object.entries(groups).map(([k, v]) => {
    const pct = v / total;
    const seg = `<span title="${k}: ${v.toLocaleString()} (${(pct * 100).toFixed(1)}%)"
      style="display:inline-block;height:20px;width:${pct * 400}px;background:${colors[k] || '#ccc'};${offset === 0 ? 'border-radius:4px 0 0 4px' : ''};margin:0"></span>`;
    offset += pct * 400;
    return seg;
  }).join('');
  const legend = Object.entries(groups).map(([k, v]) =>
    `<span style="margin:0 10px;font-size:12px"><span style="display:inline-block;width:12px;height:12px;background:${colors[k] || '#ccc'};vertical-align:middle;margin-right:4px"></span>${k}: ${v.toLocaleString()} (${(v / total * 100).toFixed(1)}%)</span>`
  ).join('');
  return `<div style="margin:12px 0"><h3 style="color:#333;margin:8px 0">状态码分布</h3>
    <div style="width:400px;display:flex;border-radius:4px;overflow:hidden">${segs}</div>
    <div style="margin-top:8px">${legend}</div></div>`;
}

function generateMarkdownReport(options) {
  const { summary, traffic, hotspots, anomalies, sessions, rawLines, args } = options;
  const lines = [];
  const now = new Date().toLocaleString();

  lines.push('# Nginx 访问日志分析报告');
  lines.push(`\n> 生成时间: ${now}`);
  lines.push(`> 分析文件: ${args.files.join(', ')}`);
  if (args.from || args.to) {
    lines.push(`> 时间范围: ${args.from || '起始'} ~ ${args.to || '至今'}`);
  }
  lines.push('');

  lines.push('## 一、关键指标');
  lines.push('');
  lines.push('| 指标 | 数值 |');
  lines.push('|------|------|');
  lines.push(`| 总PV | ${summary.totalPV.toLocaleString()} |`);
  lines.push(`| 总UV | ${summary.totalUV.toLocaleString()} |`);
  lines.push(`| 总流量 | ${summary.totalBytesFormatted} |`);
  lines.push(`| 平均响应时间 | ${formatMs(summary.avgReqTime)} |`);
  lines.push(`| P95响应时间 | ${formatMs(summary.p95ReqTime)} |`);
  lines.push(`| 总会话数 | ${sessions.length.toLocaleString()} |`);
  lines.push(`| 异常项数 | ${anomalies.anomalies.length.toLocaleString()} |`);
  lines.push('');

  lines.push('## 二、流量趋势');
  lines.push('');
  const pvSpark = buildSparkline(traffic.stats.map(s => s.pv));
  lines.push(`\`PV趋势: ${pvSpark}\``);
  lines.push('');
  lines.push('| 时间段 | PV | UV | 流量 | 平均耗时 | P95耗时 | 错误率 |');
  lines.push('|--------|----|----|------|----------|---------|--------|');
  for (const s of traffic.stats.slice(0, 30)) {
    lines.push(`| ${s.period} | ${s.pv.toLocaleString()} | ${s.uv.toLocaleString()} | ${s.bytesFormatted} | ${formatMs(s.avgReqTime)} | ${formatMs(s.p95ReqTime)} | ${s.errorRate} |`);
  }
  if (traffic.stats.length > 30) lines.push(`| ... (共${traffic.stats.length}个时间段) | | | | | | |`);
  lines.push('');

  lines.push('## 三、热点TOP排行');
  lines.push('');
  lines.push('### TOP URL');
  lines.push('| # | URL | 请求数 | 流量 | 平均耗时 | 错误率 |');
  lines.push('|---|-----|--------|------|----------|--------|');
  hotspots.topURLs.forEach((u, i) => {
    lines.push(`| ${i + 1} | ${u.url} | ${u.count.toLocaleString()} | ${u.bytesFormatted} | ${formatMs(u.avgTime)} | ${u.errorRate} |`);
  });
  lines.push('');

  lines.push('### TOP IP');
  lines.push('| # | IP | 请求数 | 流量 | UA数 | 错误数 |');
  lines.push('|---|----|--------|------|------|--------|');
  hotspots.topIPs.forEach((ip, i) => {
    lines.push(`| ${i + 1} | ${ip.ip} | ${ip.count.toLocaleString()} | ${ip.bytesFormatted} | ${ip.distinctUA} | ${ip.errorCount} |`);
  });
  lines.push('');

  lines.push('## 四、状态码分布');
  lines.push('');
  lines.push('| 状态码 | 类别 | 数量 | 占比 |');
  lines.push('|--------|------|------|------|');
  for (const s of hotspots.statusDistribution) {
    lines.push(`| ${s.status} | ${s.category} | ${s.count.toLocaleString()} | ${s.percent} |`);
  }
  lines.push('');

  lines.push('## 五、异常检测清单');
  lines.push('');
  if (anomalies.anomalies.length) {
    lines.push('| 类型 | 风险 | 分值 | 时间 | 证据 |');
    lines.push('|------|------|------|------|------|');
    for (const a of anomalies.anomalies.slice(0, 50)) {
      lines.push(`| ${a.type} | ${a.risk} | ${a.score} | ${a.time} | ${a.evidence.replace(/\|/g, '\\|')} |`);
    }
  } else {
    lines.push('✅ 未检测到异常');
  }
  lines.push('');

  lines.push('## 六、慢请求TOP');
  lines.push('');
  if (hotspots.slowRequests.length) {
    lines.push('| # | 耗时 | 状态 | 方法 | URL | IP |');
    lines.push('|---|------|------|------|-----|----|');
    hotspots.slowRequests.forEach((r, i) => {
      lines.push(`| ${i + 1} | ${formatMs(r.time)} | ${r.status} | ${r.method} | ${r.url} | ${r.ip} |`);
    });
  } else {
    lines.push('无慢请求（>=1s）');
  }
  lines.push('');

  lines.push('## 七、原始日志样例');
  lines.push('```');
  rawLines.slice(0, 20).forEach(l => lines.push(l));
  lines.push('```');
  lines.push('');

  return lines.join('\n');
}

function generateHtmlReport(options) {
  const { summary, traffic, hotspots, anomalies, sessions, rawLines, args } = options;
  const now = new Date().toLocaleString();

  let html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>Nginx 访问日志分析报告</title>
<style>
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  max-width: 1200px; margin: 0 auto; padding: 24px; background: #fafafa; color: #333; }
h1 { color: #1a237e; border-bottom: 3px solid #3f51b5; padding-bottom: 12px; }
h2 { color: #283593; background: #e8eaf6; padding: 10px 16px; border-radius: 6px; margin-top: 32px; }
h3 { color: #3949ab; }
.meta { color: #666; font-size: 14px; margin-bottom: 24px; }
table { border-collapse: collapse; width: 100%; margin: 16px 0; background: #fff;
  box-shadow: 0 1px 3px rgba(0,0,0,0.08); border-radius: 6px; overflow: hidden; }
th { background: #3f51b5; color: #fff; padding: 12px; text-align: left; font-size: 13px; }
td { padding: 10px 12px; border-bottom: 1px solid #eee; font-size: 13px; }
tr:hover td { background: #f5f5f5; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px,1fr)); gap: 16px; margin: 16px 0; }
.kpi-card { background: #fff; border-radius: 8px; padding: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.08);
  border-left: 4px solid #3f51b5; }
.kpi-label { color: #888; font-size: 12px; text-transform: uppercase; }
.kpi-value { font-size: 28px; font-weight: 700; color: #1a237e; margin-top: 8px; }
.kpi-card.warn { border-left-color: #ff9800; }
.kpi-card.danger { border-left-color: #f44336; }
.risk-high { color: #f44336; font-weight: 700; }
.risk-mid { color: #ff9800; font-weight: 700; }
.risk-low { color: #2196f3; }
pre { background: #263238; color: #eceff1; padding: 16px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; }
.badge-2xx { background: #c8e6c9; color: #2e7d32; }
.badge-3xx { background: #bbdefb; color: #1565c0; }
.badge-4xx { background: #ffe0b2; color: #e65100; }
.badge-5xx { background: #ffcdd2; color: #c62828; }
</style>
</head>
<body>
<h1>📊 Nginx 访问日志分析报告</h1>
<div class="meta">
  生成时间: <strong>${escapeHtml(now)}</strong> |
  分析文件: <code>${escapeHtml(args.files.join(', '))}</code>`;
  if (args.from || args.to) {
    html += ` | 时间范围: <strong>${escapeHtml(args.from || '起始')} ~ ${escapeHtml(args.to || '至今')}</strong>`;
  }
  html += `</div>`;

  html += `<h2>📈 关键指标</h2>
  <div class="kpi-grid">
    <div class="kpi-card"><div class="kpi-label">总PV</div><div class="kpi-value">${summary.totalPV.toLocaleString()}</div></div>
    <div class="kpi-card"><div class="kpi-label">总UV</div><div class="kpi-value">${summary.totalUV.toLocaleString()}</div></div>
    <div class="kpi-card"><div class="kpi-label">总流量</div><div class="kpi-value" style="font-size:22px">${summary.totalBytesFormatted}</div></div>
    <div class="kpi-card"><div class="kpi-label">平均响应</div><div class="kpi-value" style="font-size:22px">${formatMs(summary.avgReqTime)}</div></div>
    <div class="kpi-card"><div class="kpi-label">P95响应</div><div class="kpi-value" style="font-size:22px">${formatMs(summary.p95ReqTime)}</div></div>
    <div class="kpi-card warn"><div class="kpi-label">异常项</div><div class="kpi-value">${anomalies.anomalies.length.toLocaleString()}</div></div>
    <div class="kpi-card"><div class="kpi-label">总会话</div><div class="kpi-value">${sessions.length.toLocaleString()}</div></div>
  </div>`;

  html += `<h2>📉 流量趋势</h2>`;
  html += buildHtmlBarChart(
    traffic.stats.map(s => s.pv),
    traffic.stats.map(s => s.period.slice(-5)),
    'PV 趋势图'
  );
  html += buildHtmlBarChart(
    traffic.stats.map(s => Math.round(s.bytes / 1024)),
    traffic.stats.map(s => s.period.slice(-5)),
    '流量趋势图 (KB)'
  );

  html += `<table><tr><th>时间段</th><th>PV</th><th>UV</th><th>流量</th><th>平均耗时</th><th>P95</th><th>错误率</th></tr>`;
  for (const s of traffic.stats.slice(0, 30)) {
    html += `<tr><td>${escapeHtml(s.period)}</td><td>${s.pv.toLocaleString()}</td><td>${s.uv.toLocaleString()}</td>
      <td>${s.bytesFormatted}</td><td>${formatMs(s.avgReqTime)}</td><td>${formatMs(s.p95ReqTime)}</td><td>${s.errorRate}</td></tr>`;
  }
  html += `</table>`;

  html += `<h2>🔥 热点排行</h2>`;
  html += `<h3>TOP URL</h3><table><tr><th>#</th><th>URL</th><th>请求数</th><th>流量</th><th>平均耗时</th><th>错误率</th></tr>`;
  hotspots.topURLs.forEach((u, i) => {
    html += `<tr><td>${i + 1}</td><td><code>${escapeHtml(u.url)}</code></td>
      <td>${u.count.toLocaleString()}</td><td>${u.bytesFormatted}</td>
      <td>${formatMs(u.avgTime)}</td><td>${u.errorRate}</td></tr>`;
  });
  html += `</table>`;

  html += `<h3>TOP IP</h3><table><tr><th>#</th><th>IP</th><th>请求数</th><th>流量</th><th>UA数</th><th>错误数</th></tr>`;
  hotspots.topIPs.forEach((ip, i) => {
    html += `<tr><td>${i + 1}</td><td><code>${escapeHtml(ip.ip)}</code></td>
      <td>${ip.count.toLocaleString()}</td><td>${ip.bytesFormatted}</td>
      <td>${ip.distinctUA}</td><td>${ip.errorCount}</td></tr>`;
  });
  html += `</table>`;

  html += `<h2>🚦 状态码分布</h2>`;
  html += buildStatusPie(hotspots.statusDistribution);
  html += `<table><tr><th>状态码</th><th>类别</th><th>数量</th><th>占比</th><th>流量</th></tr>`;
  for (const s of hotspots.statusDistribution) {
    html += `<tr><td><span class="badge badge-${s.category}">${s.status}</span></td>
      <td>${s.category}</td><td>${s.count.toLocaleString()}</td><td>${s.percent}</td><td>${s.bytesFormatted}</td></tr>`;
  }
  html += `</table>`;

  html += `<h2>⚠️ 异常检测</h2>`;
  if (anomalies.anomalies.length) {
    html += `<table><tr><th>类型</th><th>风险等级</th><th>分值</th><th>时间</th><th>证据</th></tr>`;
    for (const a of anomalies.anomalies.slice(0, 50)) {
      const cls = a.score >= 80 ? 'risk-high' : a.score >= 50 ? 'risk-mid' : 'risk-low';
      html += `<tr><td>${escapeHtml(a.type)}</td>
        <td class="${cls}">${escapeHtml(a.risk)}</td><td>${a.score}</td>
        <td>${escapeHtml(a.time)}</td><td>${escapeHtml(a.evidence)}</td></tr>`;
    }
    html += `</table>`;
  } else {
    html += `<p>✅ 未检测到明显异常</p>`;
  }

  html += `<h2>🐢 慢请求 TOP</h2>`;
  if (hotspots.slowRequests.length) {
    html += `<table><tr><th>#</th><th>耗时</th><th>状态</th><th>方法</th><th>URL</th><th>IP</th></tr>`;
    hotspots.slowRequests.forEach((r, i) => {
      html += `<tr><td>${i + 1}</td><td>${formatMs(r.time)}</td>
        <td><span class="badge badge-${r.status >= 500 ? '5xx' : r.status >= 400 ? '4xx' : '2xx'}">${r.status}</span></td>
        <td>${escapeHtml(r.method)}</td><td><code>${escapeHtml(r.url)}</code></td>
        <td><code>${escapeHtml(r.ip)}</code></td></tr>`;
    });
    html += `</table>`;
  } else {
    html += `<p>无慢请求（>=1s）</p>`;
  }

  html += `<h2>📋 原始日志样例</h2>`;
  html += `<pre>${escapeHtml(rawLines.slice(0, 20).join('\n'))}</pre>`;

  html += `</body></html>`;
  return html;
}

function writeReport(format, path, data) {
  const content = format === 'html' ? generateHtmlReport(data) : generateMarkdownReport(data);
  fs.writeFileSync(path, content, 'utf8');
  return path;
}

module.exports = { generateMarkdownReport, generateHtmlReport, writeReport };
