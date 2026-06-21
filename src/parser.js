const fs = require('fs');
const path = require('path');
const readline = require('readline');

const COMBINED_REGEX = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d{3})\s+(\d+|-)\s+"([^"]*)"\s+"([^"]*)"(?:\s+(\d+(?:\.\d+)?))?/;

const NGINX_VAR_MAP = {
  '$remote_addr': 'ip',
  '$time_local': 'time',
  '$request_method': 'method',
  '$request_uri': 'url',
  '$status': 'status',
  '$body_bytes_sent': 'bytes',
  '$http_referer': 'referer',
  '$http_user_agent': 'ua',
  '$request_time': 'requestTime'
};

function parseFormatString(format) {
  const VAR_REGEX = /\$[a-zA-Z_]+/g;
  const varReplacements = {
    '$remote_addr': { regex: '(\\S+)', field: 'ip' },
    '$time_local': { regex: '([^\\]]+)', field: 'time' },
    '$request_method': { regex: '(\\S+)', field: 'method' },
    '$request_uri': { regex: '(\\S+)', field: 'url' },
    '$status': { regex: '(\\d{3})', field: 'status' },
    '$body_bytes_sent': { regex: '(\\d+|-)', field: 'bytes' },
    '$http_referer': { regex: '([^"]*)', field: 'referer' },
    '$http_user_agent': { regex: '([^"]*)', field: 'ua' },
    '$request_time': { regex: '(?:(\\d+(?:\\.\\d+)?))?', field: 'requestTime', optional: true }
  };

  const placeholderMap = {};
  const fieldOrder = [];
  let placeholderId = 0;
  let workingFormat = format;

  workingFormat = workingFormat.replace(VAR_REGEX, (match) => {
    const v = varReplacements[match];
    if (v) {
      if (!v.optional || (v.optional && format.includes(match))) {
        fieldOrder.push(v.field);
      }
      const placeholder = `\x00VAR${placeholderId++}\x00`;
      placeholderMap[placeholder] = v.regex;
      return placeholder;
    } else {
      const defaultPlaceholder = `\x00VAR${placeholderId++}\x00`;
      placeholderMap[defaultPlaceholder] = '\\S+';
      return defaultPlaceholder;
    }
  });

  workingFormat = workingFormat.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  for (const [placeholder, regexStr] of Object.entries(placeholderMap)) {
    const escapedPlaceholder = placeholder.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    workingFormat = workingFormat.replace(new RegExp(escapedPlaceholder, 'g'), regexStr);
  }

  return { regex: new RegExp('^' + workingFormat), fieldOrder };
}

function parseTime(timeStr) {
  const m = timeStr.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-])(\d{2})(\d{2})$/);
  if (!m) return new Date(timeStr).getTime();
  const months = { Jan:0,Feb:1,Mar:2,Apr:3,May:4,Jun:5,Jul:6,Aug:7,Sep:8,Oct:9,Nov:10,Dec:11 };
  const month = months[m[2]] || 0;
  return new Date(m[3], month, m[1], m[4], m[5], m[6]).getTime();
}

function getFilesFromPath(inputPath) {
  if (!fs.existsSync(inputPath)) {
    console.error(`路径不存在: ${inputPath}`);
    process.exit(1);
  }
  const stat = fs.statSync(inputPath);
  if (stat.isFile()) return [inputPath];
  if (stat.isDirectory()) {
    const files = [];
    function walk(dir) {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const e of entries) {
        const full = path.join(dir, e.name);
        if (e.isFile()) files.push(full);
        else if (e.isDirectory()) walk(full);
      }
    }
    walk(inputPath);
    return files.sort();
  }
  return [];
}

function getIncrementalState(stateFile) {
  if (fs.existsSync(stateFile)) {
    try { return JSON.parse(fs.readFileSync(stateFile, 'utf8')); }
    catch { return {}; }
  }
  return {};
}

function saveIncrementalState(stateFile, state) {
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
}

async function* readFileLines(filePath, startByte = 0) {
  const stream = fs.createReadStream(filePath, { start: startByte });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  let bytesRead = startByte;
  for await (const line of rl) {
    bytesRead += Buffer.byteLength(line) + 1;
    yield { line, bytesRead };
  }
}

async function parseLog(inputPath, options = {}) {
  const {
    format = 'combined',
    customFormat = null,
    stateFile = null,
    fromTime = null,
    toTime = null,
    urlPrefix = null,
    statusFilter = null
  } = options;

  let parser;
  if (format === 'combined') {
    parser = { regex: COMBINED_REGEX, fieldOrder: ['ip', 'time', 'method', 'url', 'status', 'bytes', 'referer', 'ua', 'requestTime'] };
  } else if (format === 'custom' && customFormat) {
    parser = parseFormatString(customFormat);
  } else {
    throw new Error('未知的日志格式');
  }

  const files = getFilesFromPath(inputPath);
  const incrementalState = stateFile ? getIncrementalState(stateFile) : {};
  const results = [];
  const rawLines = [];
  const newState = { ...incrementalState };

  const fromTs = fromTime ? new Date(fromTime).getTime() : null;
  const toTs = toTime ? new Date(toTime + 'T23:59:59').getTime() : null;

  for (const file of files) {
    const startByte = incrementalState[file] || 0;
    let lastByte = startByte;
    let lineCount = 0;

    for await (const { line, bytesRead } of readFileLines(file, startByte)) {
      if (!line.trim()) continue;
      lastByte = bytesRead;
      lineCount++;

      const m = line.match(parser.regex);
      if (!m) continue;

      const entry = {};
      parser.fieldOrder.forEach((field, idx) => {
        entry[field] = m[idx + 1];
      });

      if (!entry.time) continue;
      entry.timestamp = parseTime(entry.time);

      if (fromTs && entry.timestamp < fromTs) continue;
      if (toTs && entry.timestamp > toTs) continue;
      if (urlPrefix && !entry.url.startsWith(urlPrefix)) continue;
      if (statusFilter && !String(entry.status).startsWith(statusFilter)) continue;

      entry.status = parseInt(entry.status);
      entry.bytes = entry.bytes === '-' ? 0 : parseInt(entry.bytes);
      entry.requestTime = entry.requestTime ? parseFloat(entry.requestTime) : null;
      entry._sourceFile = file;
      entry._rawLine = line;

      results.push(entry);
      if (rawLines.length < 100) rawLines.push(line);
    }

    newState[file] = lastByte;
  }

  if (stateFile) saveIncrementalState(stateFile, newState);
  return { entries: results, rawLines, totalLinesProcessed: results.length, files };
}

module.exports = { parseLog, parseTime };
