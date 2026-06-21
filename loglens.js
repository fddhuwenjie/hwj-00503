#!/usr/bin/env node

const parser = require('./src/parser');
const traffic = require('./src/traffic');
const hotspots = require('./src/hotspots');
const anomaly = require('./src/anomaly');
const session = require('./src/session');
const report = require('./src/report');
const path = require('path');

function printHelp() {
  console.log(`
╔══════════════════════════════════════════════════════════════════╗
║    LogLens - Nginx 访问日志分析 CLI 工具 v1.0                   ║
╚══════════════════════════════════════════════════════════════════╝

用法:
  node loglens.js <command> <input> [options]

命令:
  analyze <file|dir>     执行完整分析（推荐）
  traffic <file|dir>     仅统计流量趋势
  top <file|dir>         仅显示热点TOP排行
  anomaly <file|dir>     仅执行异常检测
  session <file|dir>     仅执行会话聚合分析
  gen-samples            生成3个预置日志样例
  help                   显示帮助信息

通用选项:
  --format <type>         日志格式: combined (默认) | custom
  --custom-format <tmpl>  自定义Nginx log_format模板字符串
  --from <YYYY-MM-DD>     起始日期 (含)
  --to <YYYY-MM-DD>       截止日期 (含)
  --url-prefix <prefix>   按URL路径前缀过滤
  --status <code>         按状态码前缀过滤 (如 4, 5xx, 200)
  --hour                  按小时统计 (默认)
  --day                   按天统计
  --top <N>               TOP排行数量，默认10
  --state-file <path>     增量分析状态文件路径
  --md <path>             输出Markdown报告
  --html <path>           输出HTML报告
  --export-session <p>    导出会话JSON到指定路径

top 命令附加选项:
  --url                   仅显示TOP URL
  --ip                    仅显示TOP IP
  --referer               仅显示TOP Referer
  --ua                    仅显示TOP User-Agent
  --status                仅显示状态码分布
  --slow                  仅显示慢请求

示例:
  node loglens.js analyze access.log
  node loglens.js analyze ./logs/ --from 2026-06-01 --to 2026-06-18 --html report.html
  node loglens.js top access.log --url --top 20
  node loglens.js analyze access.log --status 5xx --state-file .loglens-state.json
  node loglens.js session access.log --export-session sessions.json
  node loglens.js gen-samples
`);
}

function parseArgs(argv) {
  const args = {
    command: '',
    input: '',
    format: 'combined',
    customFormat: null,
    from: null,
    to: null,
    urlPrefix: null,
    statusFilter: null,
    granularity: 'hour',
    topN: 10,
    stateFile: null,
    mdReport: null,
    htmlReport: null,
    exportSession: null,
    topMode: 'all',
    files: []
  };

  if (argv.length < 3) return args;

  args.command = argv[2];
  let idx = 3;

  const needsInput = ['analyze', 'traffic', 'top', 'anomaly', 'session'];
  if (needsInput.includes(args.command) && idx < argv.length && !argv[idx].startsWith('--')) {
    args.input = argv[idx++];
    args.files = [args.input];
  }

  while (idx < argv.length) {
    const arg = argv[idx];
    switch (arg) {
      case '--format':
        args.format = argv[++idx] || 'combined';
        break;
      case '--custom-format':
        args.customFormat = argv[++idx] || null;
        break;
      case '--from':
        args.from = argv[++idx] || null;
        break;
      case '--to':
        args.to = argv[++idx] || null;
        break;
      case '--url-prefix':
        args.urlPrefix = argv[++idx] || null;
        break;
      case '--status':
        const nextArg = argv[idx + 1];
        if (nextArg && !nextArg.startsWith('--')) {
          args.statusFilter = (argv[++idx] || '').replace(/x/gi, '');
        } else {
          args.topMode = 'status';
        }
        break;
      case '--hour':
        args.granularity = 'hour';
        break;
      case '--day':
        args.granularity = 'day';
        break;
      case '--top':
        args.topN = parseInt(argv[++idx] || '10', 10);
        break;
      case '--state-file':
        args.stateFile = argv[++idx] || null;
        break;
      case '--md':
        args.mdReport = argv[++idx] || null;
        break;
      case '--html':
        args.htmlReport = argv[++idx] || null;
        break;
      case '--export-session':
        args.exportSession = argv[++idx] || null;
        break;
      case '--url':
        args.topMode = 'url';
        break;
      case '--ip':
        args.topMode = 'ip';
        break;
      case '--referer':
        args.topMode = 'referer';
        break;
      case '--ua':
        args.topMode = 'ua';
        break;
      case '--slow':
        args.topMode = 'slow';
        break;
      default:
        if (!arg.startsWith('--') && !args.input) {
          args.input = arg;
          args.files = [arg];
        }
    }
    idx++;
  }

  return args;
}

function generateSampleLogs() {
  const fs = require('fs');

  const sampleDir = path.join(process.cwd(), 'sample-logs');
  if (!fs.existsSync(sampleDir)) fs.mkdirSync(sampleDir, { recursive: true });

  function randomInt(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
  }

  function randomChoice(arr) {
    return arr[Math.floor(Math.random() * arr.length)];
  }

  function formatTime(d) {
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const pad = n => String(n).padStart(2, '0');
    return `${pad(d.getDate())}/${months[d.getMonth()]}/${d.getFullYear()}:${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} +0800`;
  }

  const normalUAs = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148',
    'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0'
  ];

  const normalURLs = [
    '/', '/index.html', '/about', '/products', '/products/list',
    '/products/detail?id=1', '/products/detail?id=2', '/api/v1/products',
    '/api/v1/user/profile', '/assets/css/main.css', '/assets/js/app.js',
    '/images/logo.png', '/contact', '/blog', '/blog/post-1', '/search?q=test'
  ];

  const normalIPs = [];
  for (let i = 0; i < 120; i++) {
    normalIPs.push(`10.${randomInt(0, 255)}.${randomInt(0, 255)}.${randomInt(1, 254)}`);
  }
  for (let i = 0; i < 80; i++) {
    normalIPs.push(`192.168.${randomInt(0, 255)}.${randomInt(1, 254)}`);
  }
  for (let i = 0; i < 60; i++) {
    normalIPs.push(`172.16.${randomInt(0, 255)}.${randomInt(1, 254)}`);
  }

  const crawlerUAs = [
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)',
    'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
    'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)',
    'python-requests/2.31.0',
    'curl/8.1.2',
    'sqlmap/1.7.2#stable (http://sqlmap.org)',
    'Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)',
    'Scrapy/2.11.0 (+https://scrapy.org)'
  ];

  const exploitURLs = [
    '/wp-login.php', '/phpmyadmin/', '/admin/', '/.env', '/.git/config',
    '/wp-admin/', '/cgi-bin/test', '/xmlrpc.php', '/wp-content/plugins/exploit.php',
    '/?id=1%27%20OR%201=1--', '/search?q=<script>alert(1)</script>',
    '/../../../../etc/passwd', '/api/v1/../admin'
  ];

  function genNormal() {
    const lines = [];
    const base = new Date('2026-06-15T00:00:00+08:00');
    for (let day = 0; day < 4; day++) {
      for (let hour = 0; hour < 24; hour++) {
        const count = (hour >= 9 && hour <= 21) ? randomInt(120, 250) : randomInt(15, 60);
        for (let i = 0; i < count; i++) {
          const t = new Date(base.getTime() + day * 86400000 + hour * 3600000 + randomInt(0, 3599) * 1000);
          const ip = randomChoice(normalIPs);
          const url = randomChoice(normalURLs);
          const method = url.startsWith('/api/') ? randomChoice(['GET', 'POST']) : 'GET';
          const status = Math.random() < 0.9 ? randomChoice([200, 200, 200, 200, 301, 304]) : randomChoice([404, 403, 400, 429]);
          const bytes = url.includes('/images/') || url.includes('/css/') || url.includes('/js/') ? randomInt(5000, 500000) : randomInt(200, 15000);
          const rt = (Math.random() * (url.startsWith('/api/') ? 1.5 : 0.5)).toFixed(3);
          const ref = Math.random() < 0.3 ? randomChoice(['https://www.google.com/', 'https://www.baidu.com/', '-']) : '-';
          const ua = randomChoice(normalUAs);
          lines.push(`${ip} - - [${formatTime(t)}] "${method} ${url} HTTP/1.1" ${status} ${bytes} "${ref}" "${ua}" ${rt}`);
        }
      }
    }
    return lines.sort((a, b) => {
      const ta = a.match(/\[([^\]]+)\]/)[1];
      const tb = b.match(/\[([^\]]+)\]/)[1];
      return ta.localeCompare(tb);
    });
  }

  function genCrawlerAttack() {
    const lines = [];
    const base = new Date('2026-06-16T00:00:00+08:00');
    for (let hour = 0; hour < 24; hour++) {
      const baseCount = randomInt(80, 150);
      for (let i = 0; i < baseCount; i++) {
        const t = new Date(base.getTime() + hour * 3600000 + randomInt(0, 3599) * 1000);
        const ip = randomChoice(normalIPs);
        const url = randomChoice(normalURLs);
        const status = Math.random() < 0.88 ? 200 : randomChoice([301, 304, 404]);
        const bytes = randomInt(200, 10000);
        const rt = (Math.random() * 0.3).toFixed(3);
        lines.push(`${ip} - - [${formatTime(t)}] "GET ${url} HTTP/1.1" ${status} ${bytes} "-" "${randomChoice(normalUAs)}" ${rt}`);
      }
    }

    const attackerIPs = [];
    for (let i = 0; i < 8; i++) {
      attackerIPs.push(`203.0.${randomInt(0, 255)}.${randomInt(1, 254)}`);
      attackerIPs.push(`45.${randomInt(32, 126)}.${randomInt(0, 255)}.${randomInt(1, 254)}`);
    }

    const attackStart = new Date('2026-06-16T03:20:00+08:00');
    const attackEnd = new Date('2026-06-16T07:45:00+08:00');
    let atime = attackStart.getTime();
    while (atime < attackEnd.getTime()) {
      for (const aip of attackerIPs.slice(0, randomInt(3, attackerIPs.length))) {
        const t = new Date(atime + randomInt(0, 5000));
        const ua = randomChoice(crawlerUAs);
        for (let k = 0; k < randomInt(2, 8); k++) {
          const tt = new Date(t.getTime() + randomInt(0, 2000));
          const url = Math.random() < 0.7 ? randomChoice(exploitURLs) : randomChoice(normalURLs);
          const method = Math.random() < 0.8 ? 'GET' : randomChoice(['POST', 'HEAD', 'OPTIONS']);
          const status = Math.random() < 0.65 ? randomChoice([404, 403, 400, 429, 405]) : randomChoice([200, 301]);
          const bytes = randomInt(100, 5000);
          const rt = (Math.random() * 0.8).toFixed(3);
          lines.push(`${aip} - - [${formatTime(tt)}] "${method} ${url} HTTP/1.1" ${status} ${bytes} "-" "${ua}" ${rt}`);
        }
      }
      atime += randomInt(8000, 25000);
    }

    return lines.sort((a, b) => {
      const ta = a.match(/\[([^\]]+)\]/)[1];
      const tb = b.match(/\[([^\]]+)\]/)[1];
      return ta.localeCompare(tb);
    });
  }

  function gen5xxSpike() {
    const lines = [];
    const base = new Date('2026-06-17T00:00:00+08:00');
    for (let hour = 0; hour < 11; hour++) {
      const count = randomInt(100, 200);
      for (let i = 0; i < count; i++) {
        const t = new Date(base.getTime() + hour * 3600000 + randomInt(0, 3599) * 1000);
        const ip = randomChoice(normalIPs);
        const url = randomChoice(normalURLs);
        const status = Math.random() < 0.92 ? randomChoice([200, 200, 301, 304]) : randomChoice([404, 400]);
        const bytes = randomInt(300, 20000);
        const rt = (Math.random() * 0.4).toFixed(3);
        lines.push(`${ip} - - [${formatTime(t)}] "GET ${url} HTTP/1.1" ${status} ${bytes} "-" "${randomChoice(normalUAs)}" ${rt}`);
      }
    }

    const spikeStart = new Date('2026-06-17T11:15:00+08:00');
    const spikeEnd = new Date('2026-06-17T11:55:00+08:00');
    const slowURLs = ['/api/v1/products', '/api/v1/user/profile', '/api/v1/search', '/api/v1/reports/generate'];
    let st = spikeStart.getTime();
    while (st < spikeEnd.getTime()) {
      for (let i = 0; i < randomInt(15, 35); i++) {
        const t = new Date(st + randomInt(0, 60000));
        const ip = randomChoice(normalIPs);
        const url = randomChoice(slowURLs);
        const method = Math.random() < 0.7 ? 'POST' : 'GET';
        const isError = Math.random() < 0.62;
        const status = isError ? randomChoice([500, 502, 503, 504, 500, 500]) : randomChoice([200, 200]);
        const bytes = isError ? randomInt(200, 2000) : randomInt(1000, 50000);
        const rt = isError ? (5 + Math.random() * 25).toFixed(3) : (2 + Math.random() * 8).toFixed(3);
        lines.push(`${ip} - - [${formatTime(t)}] "${method} ${url} HTTP/1.1" ${status} ${bytes} "-" "${randomChoice(normalUAs)}" ${rt}`);
      }
      st += 30000;
    }

    for (let hour = 12; hour < 24; hour++) {
      const count = randomInt(100, 220);
      for (let i = 0; i < count; i++) {
        const t = new Date(base.getTime() + hour * 3600000 + randomInt(0, 3599) * 1000);
        const ip = randomChoice(normalIPs);
        const url = randomChoice(normalURLs);
        const status = Math.random() < 0.9 ? randomChoice([200, 200, 301, 304]) : randomChoice([404, 400, 500]);
        const bytes = randomInt(300, 20000);
        const rt = (Math.random() * 0.5).toFixed(3);
        lines.push(`${ip} - - [${formatTime(t)}] "GET ${url} HTTP/1.1" ${status} ${bytes} "-" "${randomChoice(normalUAs)}" ${rt}`);
      }
    }

    return lines.sort((a, b) => {
      const ta = a.match(/\[([^\]]+)\]/)[1];
      const tb = b.match(/\[([^\]]+)\]/)[1];
      return ta.localeCompare(tb);
    });
  }

  const normalLines = genNormal();
  const crawlerLines = genCrawlerAttack();
  const spikeLines = gen5xxSpike();

  fs.writeFileSync(path.join(sampleDir, 'normal-traffic.log'), normalLines.join('\n') + '\n');
  fs.writeFileSync(path.join(sampleDir, 'crawler-attack.log'), crawlerLines.join('\n') + '\n');
  fs.writeFileSync(path.join(sampleDir, '5xx-spike.log'), spikeLines.join('\n') + '\n');

  console.log(`
✅ 示例日志已生成到: ${sampleDir}
├── normal-traffic.log    (${normalLines.length} 行 - 正常流量)
├── crawler-attack.log    (${crawlerLines.length} 行 - 爬虫/扫描攻击)
└── 5xx-spike.log         (${spikeLines.length} 行 - 5xx异常峰值)

使用示例:
  node loglens.js analyze sample-logs/normal-traffic.log
  node loglens.js analyze sample-logs/crawler-attack.log --html report-crawler.html
  node loglens.js anomaly sample-logs/5xx-spike.log
`);
}

async function main() {
  const args = parseArgs(process.argv);

  if (!args.command || args.command === 'help' || args.command === '-h' || args.command === '--help') {
    printHelp();
    process.exit(0);
  }

  if (args.command === 'gen-samples') {
    generateSampleLogs();
    process.exit(0);
  }

  if (!args.input) {
    console.error('❌ 请指定要分析的日志文件或目录路径');
    printHelp();
    process.exit(1);
  }

  const validCommands = ['analyze', 'traffic', 'top', 'anomaly', 'session'];
  if (!validCommands.includes(args.command)) {
    console.error(`❌ 未知命令: ${args.command}`);
    printHelp();
    process.exit(1);
  }

  try {
    console.log(`\n🔍 正在解析日志: ${args.input} ...`);
    const parseResult = await parser.parseLog(args.input, {
      format: args.format,
      customFormat: args.customFormat,
      stateFile: args.stateFile,
      fromTime: args.from,
      toTime: args.to,
      urlPrefix: args.urlPrefix,
      statusFilter: args.statusFilter
    });

    console.log(`✅ 解析完成，共 ${parseResult.entries.length} 条有效记录 (${parseResult.files.length} 个文件)`);

    if (parseResult.entries.length === 0) {
      console.warn('⚠️ 没有解析到符合条件的日志记录');
      process.exit(0);
    }

    const outputs = [];

    if (args.command === 'analyze' || args.command === 'traffic') {
      const trafficResult = traffic.analyzeTraffic(parseResult.entries, args.granularity);
      outputs.push({ key: 'traffic', data: trafficResult, text: traffic.formatTrafficOutput(trafficResult) });
    }

    if (args.command === 'analyze' || args.command === 'top') {
      const hotspotResult = hotspots.analyzeHotspots(parseResult.entries, { topN: args.topN });
      const mode = args.command === 'top' ? args.topMode : 'all';
      outputs.push({ key: 'hotspots', data: hotspotResult, text: hotspots.formatHotspotsOutput(hotspotResult, { mode }) });
    }

    if (args.command === 'analyze' || args.command === 'anomaly') {
      const anomalyResult = anomaly.detectAnomalies(parseResult.entries);
      outputs.push({ key: 'anomalies', data: anomalyResult, text: anomaly.formatAnomalyOutput(anomalyResult) });
    }

    if (args.command === 'analyze' || args.command === 'session') {
      const sessionResult = session.aggregateSessions(parseResult.entries);
      outputs.push({
        key: 'sessions',
        data: sessionResult,
        text: session.formatSessionOutput(sessionResult, {
          topN: args.topN,
          exportPath: args.exportSession
        })
      });
    }

    for (const out of outputs) {
      console.log(out.text);
    }

    if (args.mdReport || args.htmlReport) {
      const reportData = {
        summary: outputs.find(o => o.key === 'traffic')?.data.summary || {
          totalPV: parseResult.entries.length,
          totalUV: new Set(parseResult.entries.map(e => e.ip)).size,
          totalBytesFormatted: '0 B',
          avgReqTime: null,
          p95ReqTime: 0
        },
        traffic: outputs.find(o => o.key === 'traffic')?.data || {
          stats: [{ period: 'none', pv: 0, uv: 0, bytesFormatted: '0', avgReqTime: 0, p95ReqTime: 0, errorRate: '0%' }]
        },
        hotspots: outputs.find(o => o.key === 'hotspots')?.data || {
          topURLs: [], topIPs: [], topReferers: [], topUAs: [],
          statusDistribution: [], slowRequests: []
        },
        anomalies: outputs.find(o => o.key === 'anomalies')?.data || { anomalies: [], stats: {} },
        sessions: outputs.find(o => o.key === 'sessions')?.data || [],
        rawLines: parseResult.rawLines,
        args
      };

      if (args.mdReport) {
        const p = report.writeReport('md', args.mdReport, reportData);
        console.log(`\n📄 Markdown 报告已生成: ${p}`);
      }
      if (args.htmlReport) {
        const p = report.writeReport('html', args.htmlReport, reportData);
        console.log(`\n🌐 HTML 报告已生成: ${p}`);
      }
    }

    console.log('\n🎉 分析完成');

  } catch (err) {
    console.error('❌ 执行出错:', err.message);
    console.error(err.stack);
    process.exit(1);
  }
}

main();
