const fs = require('fs');
const { renderTable, formatMs } = require('./traffic');

const SESSION_TIMEOUT = 30 * 60 * 1000;

function aggregateSessions(entries) {
  const sessions = new Map();

  const sorted = [...entries].sort((a, b) => a.timestamp - b.timestamp);

  for (const e of sorted) {
    const key = `${e.ip}|${e.ua}`;
    if (!sessions.has(key)) {
      sessions.set(key, {
        sessionId: key,
        ip: e.ip,
        ua: e.ua,
        requests: [],
        startTime: e.timestamp,
        endTime: e.timestamp,
        firstUrl: e.url,
        lastUrl: e.url
      });
    }
    const sess = sessions.get(key);
    const lastTs = sess.requests.length ? sess.requests[sess.requests.length - 1].timestamp : e.timestamp;

    if (e.timestamp - lastTs > SESSION_TIMEOUT) {
      sess.requests.push({
        timestamp: e.timestamp,
        url: e.url,
        method: e.method,
        status: e.status,
        bytes: e.bytes,
        referer: e.referer,
        timeStr: e.time,
        _sessionBreak: true
      });
    } else {
      sess.requests.push({
        timestamp: e.timestamp,
        url: e.url,
        method: e.method,
        status: e.status,
        bytes: e.bytes,
        referer: e.referer,
        timeStr: e.time
      });
    }

    sess.endTime = Math.max(sess.endTime, e.timestamp);
    sess.lastUrl = e.url;
  }

  const result = [];
  for (const sess of sessions.values()) {
    const path = sess.requests.map(r => r.url);
    const pathSet = new Set(path);
    const duration = sess.endTime - sess.startTime;

    let estimatedStay = 0;
    for (let i = 1; i < sess.requests.length; i++) {
      if (!sess.requests[i]._sessionBreak) {
        estimatedStay += sess.requests[i].timestamp - sess.requests[i - 1].timestamp;
      }
    }

    result.push({
      sessionKey: sess.sessionId,
      ip: sess.ip,
      ua: sess.ua,
      requestCount: sess.requests.length,
      uniqueUrls: pathSet.size,
      startTime: new Date(sess.startTime).toISOString().replace('T', ' ').slice(0, 19),
      endTime: new Date(sess.endTime).toISOString().replace('T', ' ').slice(0, 19),
      duration,
      durationFormatted: formatMs(duration),
      estimatedStay,
      estimatedStayFormatted: formatMs(estimatedStay),
      entryPage: sess.firstUrl,
      exitPage: sess.lastUrl,
      path,
      errorCount: sess.requests.filter(r => r.status >= 400).length,
      totalBytes: sess.requests.reduce((s, r) => s + (r.bytes || 0), 0),
      requests: sess.requests.map(r => ({
        time: r.timeStr,
        method: r.method,
        url: r.url,
        status: r.status,
        bytes: r.bytes
      }))
    });
  }

  result.sort((a, b) => b.requestCount - a.requestCount);

  return result;
}

function exportSessionsJSON(sessions, filePath) {
  const exportData = {
    exportedAt: new Date().toISOString(),
    totalSessions: sessions.length,
    sessions: sessions.map(s => ({
      sessionKey: s.sessionKey,
      ip: s.ip,
      ua: s.ua,
      requestCount: s.requestCount,
      uniqueUrls: s.uniqueUrls,
      startTime: s.startTime,
      endTime: s.endTime,
      estimatedStay: s.estimatedStayFormatted,
      entryPage: s.entryPage,
      exitPage: s.exitPage,
      totalBytes: s.totalBytes,
      errorCount: s.errorCount,
      requests: s.requests
    }))
  };
  fs.writeFileSync(filePath, JSON.stringify(exportData, null, 2));
  return filePath;
}

function formatSessionOutput(sessions, options = {}) {
  const lines = [];
  const topN = options.topN || 15;
  const showTop = sessions.slice(0, topN);

  lines.push('\n╔══════════════════════════════════════════════════════════════╗');
  lines.push('║                      会话聚合分析                           ║');
  lines.push('╚══════════════════════════════════════════════════════════════╝');

  const totalRequests = sessions.reduce((s, v) => s + v.requestCount, 0);
  const avgReqPerSession = sessions.length ? totalRequests / sessions.length : 0;
  const avgDuration = sessions.length ?
    sessions.reduce((s, v) => s + v.estimatedStay, 0) / sessions.length : 0;

  lines.push(renderTable(
    ['指标', '数值'],
    [
      ['总会话数', sessions.length.toLocaleString()],
      ['总请求数', totalRequests.toLocaleString()],
      ['平均每会话请求', avgReqPerSession.toFixed(2)],
      ['平均停留时长', formatMs(avgDuration)],
      ['唯一IP数', new Set(sessions.map(s => s.ip)).size.toLocaleString()]
    ]
  ));

  lines.push(`\nTOP ${showTop.length} 活跃会话：`);
  lines.push(renderTable(
    ['#', 'IP', '请求数', 'URL数', '停留时间', '入口页', '退出页', '错误'],
    showTop.map((s, i) => [
      i + 1,
      s.ip,
      s.requestCount.toLocaleString(),
      s.uniqueUrls,
      s.estimatedStayFormatted,
      s.entryPage.length > 25 ? s.entryPage.slice(0, 22) + '...' : s.entryPage,
      s.exitPage.length > 25 ? s.exitPage.slice(0, 22) + '...' : s.exitPage,
      s.errorCount
    ])
  ));

  if (options.exportPath) {
    const p = exportSessionsJSON(sessions, options.exportPath);
    lines.push(`\n📤 会话数据已导出: ${p}`);
  }

  return lines.join('\n');
}

module.exports = { aggregateSessions, exportSessionsJSON, formatSessionOutput };
