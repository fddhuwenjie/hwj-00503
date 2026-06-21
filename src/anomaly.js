const { renderTable } = require('./traffic');

const CRAWLER_KEYWORDS = [
  'bot', 'crawl', 'spider', 'slurp', 'bing', 'googlebot', 'baiduspider',
  'yandex', 'duckduckbot', 'facebot', 'ia_archiver', 'archive.org',
  'scrapy', 'curl', 'wget', 'python-requests', 'httpclient', 'java/',
  'go-http-client', 'ruby', 'php/', 'libwww-perl', 'lwp-', 'scanner',
  'nikto', 'sqlmap', 'nmap', 'masscan', 'zgrab', 'censys', 'shodan',
  'semrush', 'ahrefs', 'majestic', 'dotbot', 'rogerbot', 'applebot',
  'headlesschrome', 'phantomjs', 'selenium', 'puppeteer', 'playwright'
];

const SUSPICIOUS_PATH_PATTERNS = [
  /wp-(login|admin|content|includes)/i,
  /phpmyadmin/i,
  /\.(sql|bak|backup|old|zip|tar|gz|rar)$/i,
  /\/(admin|administrator|cpanel|wp-admin)/i,
  /\/?(.*)\.php$/i,
  /\/etc\/passwd/i,
  /\/\.env/i,
  /\/\.git\//i,
  /xmlrpc\.php/i,
  /cgi-bin/i
];

function bucket5Min(ts) {
  const d = new Date(ts);
  d.setSeconds(0);
  d.setMilliseconds(0);
  const m = Math.floor(d.getMinutes() / 5) * 5;
  d.setMinutes(m);
  return d.getTime();
}

function riskLevel(score) {
  if (score >= 80) return { level: '严重', color: '!!!RED!!!' };
  if (score >= 50) return { level: '中等', color: '!!!YELLOW!!!' };
  if (score >= 20) return { level: '低', color: '!!!BLUE!!!' };
  return { level: '信息', color: '' };
}

function detectAnomalies(entries) {
  const anomalies = [];

  const ipEvents = new Map();
  for (const e of entries) {
    if (!ipEvents.has(e.ip)) ipEvents.set(e.ip, []);
    ipEvents.get(e.ip).push(e);
  }

  const bucket404 = new Map();
  const bucket5xx = new Map();
  const uaEvents = new Map();
  const crawlerIPs = new Set();

  for (const e of entries) {
    const b = bucket5Min(e.timestamp);
    if (e.status === 404) {
      bucket404.set(b, (bucket404.get(b) || 0) + 1);
    }
    if (e.status >= 500 && e.status < 600) {
      bucket5xx.set(b, (bucket5xx.get(b) || 0) + 1);
    }
    const uaLower = (e.ua || '').toLowerCase();
    if (CRAWLER_KEYWORDS.some(k => uaLower.includes(k))) {
      crawlerIPs.add(e.ip);
    }
    if (!uaEvents.has(uaLower)) uaEvents.set(uaLower, new Set());
    uaEvents.get(uaLower).add(e.ip);

    if (SUSPICIOUS_PATH_PATTERNS.some(p => p.test(e.url)) && !crawlerIPs.has(e.ip)) {
      crawlerIPs.add(e.ip);
    }
  }

  const total404 = entries.filter(e => e.status === 404).length;
  const total5xx = entries.filter(e => e.status >= 500).length;
  const totalEntries = entries.length || 1;
  const baseline404 = total404 / Math.max(bucket404.size, 1);
  const baseline5xx = total5xx / Math.max(bucket5xx.size, 1);

  for (const [bkey, count] of bucket404) {
    if (baseline404 > 0 && count >= baseline404 * 3 && count >= 10) {
      const r = riskLevel(count >= baseline404 * 5 ? 90 : 60);
      anomalies.push({
        type: '404暴增',
        risk: r.level,
        score: count >= baseline404 * 5 ? 90 : 60,
        time: new Date(bkey).toISOString().replace('T', ' ').slice(0, 19),
        evidence: `5分钟内${count}次404，基线${baseline404.toFixed(1)}，倍数${(count / baseline404).toFixed(1)}x`
      });
    }
  }

  for (const [bkey, count] of bucket5xx) {
    if (baseline5xx > 0 && count >= baseline5xx * 3 && count >= 5) {
      const r = riskLevel(count >= baseline5xx * 5 ? 90 : 60);
      anomalies.push({
        type: '5xx暴增',
        risk: r.level,
        score: count >= baseline5xx * 5 ? 90 : 60,
        time: new Date(bkey).toISOString().replace('T', ' ').slice(0, 19),
        evidence: `5分钟内${count}次5xx，基线${baseline5xx.toFixed(1)}，倍数${(count / baseline5xx).toFixed(1)}x`
      });
    }
  }

  for (const [ip, events] of ipEvents) {
    const isCrawler = crawlerIPs.has(ip);
    const distinctUA = new Set(events.map(e => e.ua)).size;
    const distinctURL = new Set(events.map(e => e.url)).size;
    const errorCount = events.filter(e => e.status >= 400).length;
    const errorRate = events.length ? errorCount / events.length : 0;

    const ipBuckets = new Map();
    for (const e of events) {
      const b = bucket5Min(e.timestamp);
      ipBuckets.set(b, (ipBuckets.get(b) || 0) + 1);
    }
    const maxInBucket = Math.max(...ipBuckets.values(), 0);

    let score = 0;
    const reasons = [];

    if (isCrawler) {
      score += 40;
      reasons.push('疑似爬虫UA/探测路径');
    }
    if (events.length >= 1000) { score += 30; reasons.push(`总请求量${events.length}`); }
    else if (events.length >= 300) { score += 15; reasons.push(`总请求量${events.length}`); }
    if (maxInBucket >= 100) { score += 35; reasons.push(`5分钟峰值${maxInBucket}`); }
    else if (maxInBucket >= 50) { score += 20; reasons.push(`5分钟峰值${maxInBucket}`); }
    if (errorRate >= 0.8 && errorCount >= 20) { score += 30; reasons.push(`错误率${(errorRate * 100).toFixed(0)}%`); }
    else if (errorRate >= 0.5 && errorCount >= 10) { score += 15; reasons.push(`错误率${(errorRate * 100).toFixed(0)}%`); }
    if (distinctURL >= 200) { score += 20; reasons.push(`探测${distinctURL}个不同URL`); }
    if (distinctUA >= 5) { score += 10; reasons.push(`使用${distinctUA}个不同UA`); }

    if (score >= 20) {
      const r = riskLevel(score);
      anomalies.push({
        type: isCrawler ? '疑似爬虫/扫描器' : '高频可疑IP',
        risk: r.level,
        score,
        time: '-',
        ip,
        evidence: `IP:${ip}，请求:${events.length}，UA:${distinctUA}，URL:${distinctURL}，错误:${errorCount} | ${reasons.join('; ')}`
      });
    }
  }

  for (const [ua, ips] of uaEvents) {
    if (!ua) continue;
    if (ips.size >= 50 && CRAWLER_KEYWORDS.some(k => ua.includes(k))) {
      const r = riskLevel(70);
      anomalies.push({
        type: '异常UA集群',
        risk: r.level,
        score: 70,
        time: '-',
        evidence: `UA: ${ua.length > 80 ? ua.slice(0, 77) + '...' : ua}，来自${ips.size}个IP`
      });
    }
  }

  anomalies.sort((a, b) => b.score - a.score);

  return {
    anomalies,
    stats: {
      total404,
      total5xx,
      crawlerIPCount: crawlerIPs.size,
      suspiciousRate: anomalies.length ? (anomalies.filter(a => a.score >= 50).length / anomalies.length * 100).toFixed(1) : '0'
    }
  };
}

function formatAnomalyOutput(result) {
  const { anomalies, stats } = result;
  const lines = [];

  lines.push('\n╔══════════════════════════════════════════════════════════════╗');
  lines.push('║                      异常检测报告                           ║');
  lines.push('╚══════════════════════════════════════════════════════════════╝');

  lines.push(renderTable(
    ['指标', '数值'],
    [
      ['总404数', stats.total404.toLocaleString()],
      ['总5xx数', stats.total5xx.toLocaleString()],
      ['疑似爬虫IP数', stats.crawlerIPCount.toLocaleString()],
      ['发现异常项', anomalies.length.toLocaleString()],
      ['严重/中等占比', stats.suspiciousRate + '%']
    ]
  ));

  if (anomalies.length) {
    lines.push('\n异常详情：');
    lines.push(renderTable(
      ['类型', '风险等级', '分值', '时间', '证据'],
      anomalies.map(a => [
        a.type, a.risk, a.score,
        a.time,
        a.evidence.length > 80 ? a.evidence.slice(0, 77) + '...' : a.evidence
      ])
    ));
  } else {
    lines.push('\n✅ 未检测到明显异常');
  }

  return lines.join('\n');
}

module.exports = { detectAnomalies, formatAnomalyOutput };
