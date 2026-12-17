import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runBuiltinStaticScan } from './static-scanner.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BASE_DIR = path.resolve(__dirname, '..');
const REPORTS_DIR = path.join(BASE_DIR, 'reports');
const SHANNON_DIR = path.join(BASE_DIR, 'shannon');
const CONFIG_PATH = path.join(__dirname, 'config.local.json');
const SHANNON_COST_PATH = path.join(__dirname, 'shannon-cost.local.json');

function pickFirstExisting(candidates, fallback = '') {
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return fallback;
}

const JDK_HOME = pickFirstExisting([
  process.env.JAVA_HOME
], '');
const EDGE_PATH = pickFirstExisting([
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'
], 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe');
const DOCKER_EXE = pickFirstExisting([
  path.join(os.homedir(), 'AppData', 'Local', 'Programs', 'DockerDesktop', 'resources', 'bin', 'docker.exe'),
  'C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe'
], 'docker');

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 18888;
const SESSION_TOKEN = crypto.randomBytes(32).toString('hex');

if (!fs.existsSync(REPORTS_DIR)) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
}

const sseClients = new Set();
let activeRun = null;

function sanitizeLog(text) {
  if (!text) return '';
  return String(text)
    .replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '')
    .replace(/sk-[A-Za-z0-9_-]{6,}/g, 'sk-***REDACTED***')
    .replace(/(SHANNON_AI_API_KEY\s*=\s*)[^\s'"]+/gi, '$1***REDACTED***')
    .replace(/(Cookie:\s*)[^\s"']+/gi, '$1***REDACTED***')
    .replace(/(-cookie\s+)[^\s"']+/gi, '$1***REDACTED***');
}

function broadcast(event, data) {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(payload);
    } catch {
      sseClients.delete(res);
    }
  }
}

function emitLog(level, message) {
  const line = `[${new Date().toLocaleTimeString('zh-CN', { hour12: false })}] ${sanitizeLog(message)}`;
  broadcast('log', { level, message: line });
}

function sendJson(res, statusCode, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function isAllowedHost(req) {
  const host = String(req.headers.host || '').toLowerCase();
  return host === `${HOST}:${PORT}` || host === `localhost:${PORT}`;
}

function checkCsrf(req, res) {
  if (!isAllowedHost(req)) {
    sendJson(res, 403, { error: 'Forbidden host' });
    return false;
  }
  const token = req.headers['x-csrf-token'];
  if (typeof token !== 'string' || token !== SESSION_TOKEN) {
    sendJson(res, 403, { error: 'Invalid or missing CSRF token' });
    return false;
  }
  return true;
}

function readJsonBody(req, limitBytes = 65536) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function execPromise(cmd, args, options = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { windowsHide: true, timeout: 8000, ...options }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        stdout: String(stdout || '').trim(),
        stderr: String(stderr || '').trim()
      });
    });
  });
}

function deriveMachineKey() {
  const seed = `${os.hostname()}|${os.userInfo().username}|sec-scanner-v2`;
  return crypto.createHash('sha256').update(seed, 'utf8').digest();
}

function encryptSecret(plain) {
  if (!plain) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveMachineKey(), iv);
  const enc = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    data: enc.toString('hex')
  };
}

function decryptSecret(encObj) {
  if (!encObj || !encObj.iv || !encObj.tag || !encObj.data) return '';
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', deriveMachineKey(), Buffer.from(encObj.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(encObj.tag, 'hex'));
    const dec = Buffer.concat([decipher.update(Buffer.from(encObj.data, 'hex')), decipher.final()]);
    return dec.toString('utf8');
  } catch {
    return '';
  }
}

function maskSecret(plain) {
  if (!plain) return '';
  if (plain.length <= 8) return '****';
  return `${plain.slice(0, 4)}****${plain.slice(-4)}`;
}

function loadRawConfig() {
  const defaults = {
    targetUrl: '',
    sourceDir: '',
    provider: 'deepseek',
    modelId: 'deepseek-chat',
    baseUrl: 'https://api.deepseek.com/v1',
    staticEngine: 'builtin',
    theme: 'light',
    apiKeyEnc: null
  };
  if (!fs.existsSync(CONFIG_PATH)) return defaults;
  try {
    const parsed = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    return { ...defaults, ...parsed };
  } catch {
    return defaults;
  }
}

function getSafePublicConfig() {
  const raw = loadRawConfig();
  const decrypted = decryptSecret(raw.apiKeyEnc);
  return {
    targetUrl: raw.targetUrl || '',
    sourceDir: raw.sourceDir || '',
    provider: raw.provider || 'deepseek',
    modelId: raw.modelId || 'deepseek-chat',
    baseUrl: raw.baseUrl || '',
    staticEngine: raw.staticEngine || 'builtin',
    theme: raw.theme || 'light',
    hasApiKey: Boolean(decrypted),
    apiKeyMasked: decrypted ? maskSecret(decrypted) : ''
  };
}

function saveLocalConfig(patch) {
  const cur = loadRawConfig();
  const next = {
    targetUrl: patch.targetUrl !== undefined ? String(patch.targetUrl).trim() : cur.targetUrl,
    sourceDir: patch.sourceDir !== undefined ? String(patch.sourceDir).trim() : cur.sourceDir,
    provider: patch.provider !== undefined ? String(patch.provider).trim() : cur.provider,
    modelId: patch.modelId !== undefined ? String(patch.modelId).trim() : cur.modelId,
    baseUrl: patch.baseUrl !== undefined ? String(patch.baseUrl).trim() : cur.baseUrl,
    staticEngine: patch.staticEngine === 'docker-semgrep' ? 'docker-semgrep' : (patch.staticEngine === 'builtin' ? 'builtin' : cur.staticEngine),
    theme: patch.theme === 'dark' ? 'dark' : (patch.theme === 'light' ? 'light' : cur.theme),
    apiKeyEnc: cur.apiKeyEnc
  };
  if (patch.clearApiKey) {
    next.apiKeyEnc = null;
  } else if (patch.apiKey && String(patch.apiKey).trim()) {
    next.apiKeyEnc = encryptSecret(String(patch.apiKey).trim());
  }
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(next, null, 2), 'utf8');
  return getSafePublicConfig();
}

function getLatestSummaryCounts() {
  const reports = listReports();
  const latestMd = reports.find((r) => /^中文综合汇总报告_.*\.md$/i.test(r.name));
  if (!latestMd) return null;
  try {
    const text = fs.readFileSync(path.join(REPORTS_DIR, latestMd.name), 'utf8');
    const m = /高危\s*(\d+)\s*\|\s*中危\s*(\d+)\s*\|\s*低危\s*(\d+)\s*\|\s*信息\s*(\d+)/.exec(text);
    if (!m) return null;
    return {
      file: latestMd.name.replace(/\.md$/i, '.html'),
      '高危': Number(m[1]),
      '中危': Number(m[2]),
      '低危': Number(m[3]),
      '信息': Number(m[4])
    };
  } catch {
    return null;
  }
}

async function getEnvironmentStatus() {
  const zapReady = fs.existsSync(path.join(BASE_DIR, 'zap', 'ZAP_2.17.1', 'zap.bat'));
  const yakitReady = fs.existsSync(path.join(BASE_DIR, 'yakit', 'Yakit.exe'));
  const xrayReady = fs.existsSync(path.join(BASE_DIR, 'xray', 'xray_windows_amd64.exe'));
  const radReady = fs.existsSync(path.join(BASE_DIR, 'rad', 'rad_windows_amd64.exe'));
  const nucleiReady = fs.existsSync(path.join(BASE_DIR, 'nuclei', 'nuclei.exe'));
  const semgrepRulesReady = fs.existsSync(path.join(BASE_DIR, 'semgrep', 'rules.yml'));

  let dockerOk = false;
  let dockerVersion = '';
  let semgrepReady = false;
  const dockerCmd = fs.existsSync(DOCKER_EXE) ? DOCKER_EXE : 'docker';
  const dockerRes = await execPromise(dockerCmd, ['info', '--format', '{{.ServerVersion}}']);
  if (dockerRes.ok && dockerRes.stdout) {
    dockerOk = true;
    dockerVersion = dockerRes.stdout;
    if (semgrepRulesReady) {
      const sgRes = await execPromise(dockerCmd, ['image', 'inspect', 'semgrep/semgrep:latest', '--format', '{{.Id}}']);
      semgrepReady = sgRes.ok && Boolean(sgRes.stdout);
    }
  }

  let wslNodeOk = false;
  let wslNodeVersion = '';
  const nodeCheckScript = 'export PATH="$HOME/.local/node/bin:$HOME/.nvm/versions/node/$(ls "$HOME/.nvm/versions/node" 2>/dev/null | sort -V | tail -n 1)/bin:$PATH"; command -v node >/dev/null 2>&1 && node -v';
  const wslRes = await execPromise('wsl', ['-d', 'Ubuntu', '--', 'bash', '-lc', nodeCheckScript]);
  if (wslRes.ok && /^v\d+\./.test(wslRes.stdout)) {
    wslNodeVersion = wslRes.stdout;
    const major = parseInt(wslNodeVersion.slice(1).split('.')[0], 10);
    wslNodeOk = major >= 22;
  }

  return {
    tools: {
      staticBuiltin: true,
      zap: zapReady,
      yakit: yakitReady,
      xray: xrayReady,
      rad: radReady,
      nuclei: nucleiReady,
      semgrep: semgrepReady,
      docker: dockerOk,
      dockerVersion,
      wslNode: wslNodeOk,
      wslNodeVersion
    },
    latestSummaryCounts: getLatestSummaryCounts(),
    running: Boolean(activeRun)
  };
}

function validateTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  return parsed.toString();
}

function toWslUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
    parsed.hostname = 'host.docker.internal';
  }
  return parsed.toString();
}

function toWslPath(winPath) {
  const normalized = path.resolve(String(winPath || '').trim());
  const match = /^([A-Za-z]):\\(.*)$/.exec(normalized);
  if (!match) return null;
  const drive = match[1].toLowerCase();
  const rest = match[2].replace(/\\/g, '/');
  return `/mnt/${drive}/${rest}`;
}

function getTimestamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function killProcessTree(proc) {
  if (!proc || proc.killed || !proc.pid) return Promise.resolve();
  return new Promise((resolve) => {
    execFile('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { windowsHide: true }, () => resolve());
  });
}

function runSpawnStep(name, cmd, args, options = {}) {
  return new Promise((resolve, reject) => {
    if (activeRun?.cancelled) {
      reject(new Error('用户已取消扫描'));
      return;
    }
    emitLog('info', `[${name}] 启动: ${cmd} ${args.join(' ')}`);
    const child = spawn(cmd, args, {
      shell: false,
      windowsHide: true,
      ...options
    });
    activeRun.currentChildren.add(child);

    let lastSpinnerText = '';
    const handleChunk = (level) => (buf) => {
      const text = buf.toString('utf8');
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const clean = trimmed.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, '').trim();
        const spinnerMatch = /^[◒◐◓◑⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏\s]+(.+?)\.{0,3}$/.exec(clean);
        if (spinnerMatch) {
          const core = spinnerMatch[1].trim();
          if (core === lastSpinnerText) continue;
          lastSpinnerText = core;
        } else if (clean !== '│') {
          lastSpinnerText = '';
        }
        emitLog(level, `[${name}] ${line}`);
      }
    };

    child.stdout?.on('data', handleChunk('stdout'));
    child.stderr?.on('data', handleChunk('stderr'));
    child.on('error', (err) => {
      activeRun?.currentChildren.delete(child);
      reject(err);
    });
    child.on('close', (code) => {
      activeRun?.currentChildren.delete(child);
      if (activeRun?.cancelled) {
        reject(new Error('用户已取消扫描'));
      } else if (code === 0) {
        emitLog('success', `[${name}] 执行完成 (exit 0)`);
        resolve();
      } else {
        reject(new Error(`[${name}] 退出码 ${code}`));
      }
    });
  });
}

async function runRadXray(targetUrl, cookie) {
  const xrayExe = path.join(BASE_DIR, 'xray', 'xray_windows_amd64.exe');
  const radExe = path.join(BASE_DIR, 'rad', 'rad_windows_amd64.exe');
  if (!fs.existsSync(xrayExe) || !fs.existsSync(radExe)) {
    throw new Error('xray 或 rad 可执行文件缺失，请先完成解压');
  }
  if (!fs.existsSync(EDGE_PATH)) {
    throw new Error(`未找到浏览器内核: ${EDGE_PATH}`);
  }

  const reportFile = `xray_${getTimestamp()}.html`;
  const reportPath = path.join(REPORTS_DIR, reportFile);
  const listenAddr = '127.0.0.1:7777';

  emitLog('info', `[rad+xray] 启动 xray 监听 ${listenAddr}，报告将保存至 reports/${reportFile}`);
  const xrayProc = spawn(xrayExe, ['webscan', '--listen', listenAddr, '--html-output', reportPath], {
    cwd: path.dirname(xrayExe),
    shell: false,
    windowsHide: true
  });
  activeRun.currentChildren.add(xrayProc);

  xrayProc.stdout?.on('data', (buf) => {
    for (const line of buf.toString('utf8').split(/\r?\n/)) {
      if (line.trim()) emitLog('stdout', `[xray] ${line}`);
    }
  });
  xrayProc.stderr?.on('data', (buf) => {
    for (const line of buf.toString('utf8').split(/\r?\n/)) {
      if (line.trim()) emitLog('stderr', `[xray] ${line}`);
    }
  });

  await new Promise((r) => setTimeout(r, 3000));

  const radDir = path.dirname(radExe);
  const radCfgPath = path.join(radDir, 'rad_config.runtime.yml');
  const edgeSlashPath = EDGE_PATH.replace(/\\/g, '/');
  const radYamlLines = [
    `exec_path: "${edgeSlashPath}"`,
    'disable_headless: true',
    'enable_image: false'
  ];
  if (cookie) {
    const safeCookie = cookie.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    radYamlLines.push(
      'domain_headers:',
      '  - domain: "*"',
      '    headers:',
      `      Cookie: "${safeCookie}"`
    );
  }
  fs.writeFileSync(radCfgPath, radYamlLines.join('\n') + '\n', 'utf8');

  const radTmpDir = path.join(radDir, 'tmp');
  if (!fs.existsSync(radTmpDir)) {
    fs.mkdirSync(radTmpDir, { recursive: true });
  }

  try {
    const radArgs = ['-t', targetUrl, '-http-proxy', listenAddr, '-c', radCfgPath];
    await runSpawnStep('rad', radExe, radArgs, {
      cwd: radDir,
      env: { ...process.env, TEMP: radTmpDir, TMP: radTmpDir }
    });
    emitLog('info', '[rad+xray] 爬虫结束，等待 5 秒以便 xray 完成被动队列扫描...');
    await new Promise((r) => setTimeout(r, 5000));
  } finally {
    try {
      if (fs.existsSync(radCfgPath)) fs.unlinkSync(radCfgPath);
    } catch {}
    activeRun.currentChildren.delete(xrayProc);
    await killProcessTree(xrayProc);
    emitLog('info', '[rad+xray] 已关闭 xray 进程');
  }
}

function buildCustomModelsConfig(provider, modelId, baseUrl) {
  const cfgPath = path.join(SHANNON_DIR, 'custom-models.json');
  const resolvedBaseUrl = (baseUrl || '').trim() || (provider === 'deepseek' ? 'https://api.deepseek.com/v1' : '');
  const compatFlags = {
    supportsDeveloperRole: false,
    supportsReasoningEffort: false,
    supportsStore: false,
    maxTokensField: 'max_tokens'
  };
  const models = provider === 'deepseek'
    ? [
        { id: 'deepseek-chat', name: 'DeepSeek Chat', contextWindow: 131072, maxTokens: 8192, compat: compatFlags },
        { id: 'deepseek-reasoner', name: 'DeepSeek Reasoner', reasoning: true, contextWindow: 131072, maxTokens: 8192, compat: compatFlags }
      ]
    : [
        { id: modelId, name: modelId, contextWindow: 131072, maxTokens: 8192, compat: compatFlags }
      ];

  const config = {
    providers: {
      [provider]: {
        baseUrl: resolvedBaseUrl,
        api: 'openai-completions',
        apiKey: 'YOUR_API_KEY',
        models
      }
    }
  };
  fs.writeFileSync(cfgPath, JSON.stringify(config, null, 2), 'utf8');
  return './custom-models.json';
}

async function precheckOpenAICompatible(baseUrl, modelId, apiKey) {
  const endpoint = `${baseUrl.replace(/\/+$/, '')}/chat/completions`;
  emitLog('info', `[Shannon] 正在直连校验模型接口: ${endpoint} (${modelId}) ...`);
  let resp;
  try {
    resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey.trim()}`
      },
      body: JSON.stringify({
        model: modelId,
        messages: [{ role: 'user', content: 'ping' }],
        max_tokens: 1
      })
    });
  } catch (err) {
    throw new Error(`无法连接到模型接口 (${endpoint}): ${err.message}`);
  }
  if (!resp.ok) {
    const errText = (await resp.text().catch(() => '')).slice(0, 300);
    if (resp.status === 401) {
      throw new Error(`API Key 无效或已过期 (HTTP 401): ${errText}`);
    }
    if (resp.status === 402) {
      throw new Error(`DeepSeek 账户余额不足，请先充值 (HTTP 402): ${errText}`);
    }
    throw new Error(`模型接口校验失败 (HTTP ${resp.status}): ${errText}`);
  }
  emitLog('success', `[Shannon] 模型直连验证通过 (${modelId})`);
}

let pendingShannonBaseline = null;
let balanceCache = { keyHash: '', fetchedAt: 0, data: null };

function readCostMap() {
  if (!fs.existsSync(SHANNON_COST_PATH)) return {};
  try {
    return JSON.parse(fs.readFileSync(SHANNON_COST_PATH, 'utf8'));
  } catch {
    return {};
  }
}

function writeCostMap(map) {
  try {
    fs.writeFileSync(SHANNON_COST_PATH, JSON.stringify(map, null, 2), 'utf8');
  } catch {}
}

async function fetchDeepSeekBalance(apiKey) {
  if (!apiKey || !apiKey.trim()) return null;
  const keyHash = crypto.createHash('sha256').update(apiKey.trim()).digest('hex').slice(0, 16);
  if (balanceCache.keyHash === keyHash && Date.now() - balanceCache.fetchedAt < 15000 && balanceCache.data) {
    return balanceCache.data;
  }
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    const resp = await fetch('https://api.deepseek.com/user/balance', {
      headers: { Authorization: `Bearer ${apiKey.trim()}` },
      signal: ctrl.signal
    });
    clearTimeout(timer);
    if (!resp.ok) return null;
    const json = await resp.json();
    const infos = Array.isArray(json.balance_infos) ? json.balance_infos : [];
    const pick = infos.find((x) => x.currency === 'CNY') || infos[0];
    if (!pick) return null;
    const data = {
      currency: pick.currency || 'CNY',
      totalBalance: Number(pick.total_balance || 0)
    };
    balanceCache = { keyHash, fetchedAt: Date.now(), data };
    return data;
  } catch {
    return null;
  }
}

async function runShannon(params) {
  const { targetUrl, sourceDir, shannonValidateOnly, provider, modelId, baseUrl, apiKey } = params;
  if (!apiKey || !apiKey.trim()) {
    throw new Error('请填写 AI 供应商 API Key');
  }
  if (!sourceDir || !fs.existsSync(sourceDir)) {
    throw new Error('请选择有效的本地源码目录');
  }

  const wslRepo = toWslPath(sourceDir);
  const wslShannonDir = toWslPath(SHANNON_DIR);
  if (!wslRepo || !wslShannonDir) {
    throw new Error('源码路径转换 WSL 路径失败');
  }

  const wslTargetUrl = toWslUrl(targetUrl);
  if (wslTargetUrl !== targetUrl) {
    emitLog('info', `[Shannon] 已自动将本机地址转换为容器可达地址: ${wslTargetUrl}`);
  }

  const envVars = {
    ...process.env,
    SHANNON_AI_API_KEY: apiKey.trim(),
    SHANNON_AI_MODEL: `${provider}:${modelId}`,
    WSLENV: 'SHANNON_AI_API_KEY/u:SHANNON_AI_MODEL/u:SHANNON_AI_BASE_URL/u'
  };

  let modelsConfigArg = '';
  if (provider === 'deepseek' || provider === 'custom') {
    const resolvedBase = (baseUrl || '').trim() || 'https://api.deepseek.com/v1';
    await precheckOpenAICompatible(resolvedBase, modelId, apiKey);
    const relCfg = buildCustomModelsConfig(provider === 'custom' ? 'custom' : 'deepseek', modelId, resolvedBase);
    modelsConfigArg = `--models-config ${relCfg}`;
  } else if (baseUrl && baseUrl.trim()) {
    envVars.SHANNON_AI_BASE_URL = baseUrl.trim();
  }

  const sq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  const validateFlag = shannonValidateOnly ? ' --validate-model' : '';
  const repoBaseName = path.basename(path.resolve(sourceDir)).replace(/[^\w.\-\u4e00-\u9fa5]/g, '_') || 'repo';
  const wslStageRepo = `/tmp/webui_shannon_src/${repoBaseName}`;

  const prepCmds = [];
  let effectiveRepo = wslRepo;
  if (!shannonValidateOnly) {
    if (provider === 'deepseek') {
      const bal = await fetchDeepSeekBalance(apiKey);
      if (bal) {
        pendingShannonBaseline = { ...bal, capturedAt: Date.now() };
      }
    }
    emitLog('info', '[Shannon] 正在过滤编译与依赖文件并缓存纯净源码至 WSL 高速磁盘...');
    prepCmds.push(
      `rm -rf ${sq(wslStageRepo)} && mkdir -p ${sq(wslStageRepo)}`,
      `tar -C ${sq(wslRepo)} --exclude=node_modules --exclude=target --exclude=dist --exclude=.git --exclude=logs --exclude=.vscode --exclude=.idea --exclude=.playwright --exclude=.shannon --exclude=build --exclude=out --exclude="*.min.js" --exclude="*.map" --exclude="*.jar" --exclude="*.class" --exclude="*.log" -cf - . | tar -C ${sq(wslStageRepo)} -xf -`
    );
    effectiveRepo = wslStageRepo;
  }

  const bashCmd = [
    'export PATH="$HOME/.local/node/bin:$HOME/.nvm/versions/node/$(ls "$HOME/.nvm/versions/node" 2>/dev/null | sort -V | tail -n 1)/bin:$PATH"',
    ...prepCmds,
    `cd ${sq(wslShannonDir)}`,
    `npx --yes @keygraph/shannon@latest start -u ${sq(wslTargetUrl)} -r ${sq(effectiveRepo)} ${modelsConfigArg}${validateFlag}`
  ].join(' && ');

  await runSpawnStep('Shannon', 'wsl', ['-d', 'Ubuntu', '--', 'bash', '-lc', bashCmd], { env: envVars });
}

async function runSemgrep(sourceDir) {
  if (!sourceDir || !fs.existsSync(sourceDir)) {
    throw new Error('请选择有效的本地源码目录后再运行 Semgrep');
  }
  const rulesPath = path.join(BASE_DIR, 'semgrep', 'rules.yml');
  if (!fs.existsSync(rulesPath)) {
    throw new Error('未找到 semgrep/rules.yml 规则文件');
  }

  const wslSrc = toWslPath(sourceDir);
  const wslRules = toWslPath(rulesPath);
  const wslOutDir = toWslPath(REPORTS_DIR);
  if (!wslSrc || !wslRules || !wslOutDir) {
    throw new Error('路径转换 WSL 路径失败');
  }

  await execPromise('wsl', ['-d', 'Ubuntu', '--', 'docker', 'rm', '-f', 'webui_semgrep_active'], { timeout: 5000 }).catch(() => null);

  const outFile = `semgrep_${getTimestamp()}.json`;
  const sq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  const bashCmd = [
    'rm -rf /tmp/webui_semgrep_src && mkdir -p /tmp/webui_semgrep_src',
    `tar -C ${sq(wslSrc)} --exclude=node_modules --exclude=target --exclude=dist --exclude=.git --exclude=logs --exclude=.vscode --exclude=.idea --exclude="*.min.js" --exclude="*.map" -cf - . | tar -C /tmp/webui_semgrep_src -xf -`,
    `docker run --name webui_semgrep_active --rm --network none -v /tmp/webui_semgrep_src:/src:ro -v ${sq(wslRules)}:/rules.yml:ro -v ${sq(wslOutDir)}:/out semgrep/semgrep:latest semgrep scan --config /rules.yml --metrics=off --disable-version-check --no-git-ignore --jobs 2 --timeout 5 --json --output /out/${outFile} /src`
  ].join(' && ');

  emitLog('info', `[Semgrep] 正在过滤 node_modules/target 等无关目录并执行离线静态扫描（约 30–60 秒）...`);
  const startAt = Date.now();
  const heartbeat = setInterval(() => {
    const sec = Math.round((Date.now() - startAt) / 1000);
    emitLog('info', `[Semgrep] 正在分析源码中（已耗时 ${sec}s，请稍候）...`);
  }, 15000);
  try {
    await runSpawnStep('Semgrep', 'wsl', ['-d', 'Ubuntu', '--', 'bash', '-lc', bashCmd]);
    emitLog('success', `[Semgrep] 扫描完成，结果已保存至 reports/${outFile}`);
  } finally {
    clearInterval(heartbeat);
    await execPromise('wsl', ['-d', 'Ubuntu', '--', 'rm', '-rf', '/tmp/webui_semgrep_src'], { timeout: 5000 }).catch(() => null);
  }
}

async function executeScanPipeline(params) {
  const { targetUrl, cookie, sourceDir, tools, shannonValidateOnly } = params;
  activeRun = { cancelled: false, currentChildren: new Set() };
  broadcast('state', { running: true });

  try {
    if (shannonValidateOnly) {
      emitLog('info', '=== 开始 AI 模型连通性预检 (Shannon --validate-model) ===');
      await runShannon({ ...params, shannonValidateOnly: true });
      emitLog('success', '=== 模型预检全部通过，可以正式启动扫描 ===');
      return;
    }

    const useStatic = Boolean(tools.staticScan || tools.semgrep);
    if (useStatic) {
      try {
        const cfg = loadRawConfig();
        const engine = params.staticEngine || cfg.staticEngine || 'builtin';
        if (engine === 'docker-semgrep') {
          await runSemgrep(sourceDir);
        } else {
          const outPath = path.join(REPORTS_DIR, `static_${getTimestamp()}.json`);
          await runBuiltinStaticScan(sourceDir, outPath, emitLog);
        }
      } catch (err) {
        if (activeRun?.cancelled) throw err;
        emitLog('error', `[静态源码扫描] 阶段异常（不影响后续引擎继续执行）: ${err.message}`);
      }
    }

    if (tools.nuclei) {
      try {
        const nucleiExe = path.join(BASE_DIR, 'nuclei', 'nuclei.exe');
        const nucleiTpl = path.join(BASE_DIR, 'nuclei', 'templates');
        if (!fs.existsSync(nucleiExe)) throw new Error('nuclei.exe 不存在，请先解压');
        const reportPath = path.join(REPORTS_DIR, `nuclei_${getTimestamp()}.txt`);
        const args = ['-u', targetUrl, '-o', reportPath, '-duc', '-nc'];
        if (fs.existsSync(nucleiTpl)) args.push('-t', nucleiTpl.replace(/\\/g, '/'));
        if (cookie) args.push('-H', `Cookie: ${cookie}`);
        await runSpawnStep('Nuclei', nucleiExe, args, { cwd: path.dirname(nucleiExe) });
      } catch (err) {
        if (activeRun?.cancelled) throw err;
        emitLog('error', `[Nuclei] 阶段异常（不影响后续引擎继续执行）: ${err.message}`);
      }
    }

    if (tools.radXray) {
      try {
        await runRadXray(targetUrl, cookie);
      } catch (err) {
        if (activeRun?.cancelled) throw err;
        emitLog('error', `[rad+xray] 阶段异常（不影响后续引擎继续执行）: ${err.message}`);
      }
    }

    if (tools.shannon) {
      try {
        await runShannon({ ...params, shannonValidateOnly: false });
      } catch (err) {
        if (activeRun?.cancelled) throw err;
        emitLog('error', `[Shannon] 阶段异常: ${err.message}`);
      }
    }

    emitLog('success', '=== 所有选定扫描任务已执行完毕 ===');
  } catch (err) {
    emitLog('error', `扫描中止或失败: ${err.message}`);
  } finally {
    activeRun = null;
    broadcast('state', { running: false });
    broadcast('reports_updated', {});
  }
}

function listReports() {
  if (!fs.existsSync(REPORTS_DIR)) return [];
  return fs.readdirSync(REPORTS_DIR)
    .map((name) => {
      const full = path.join(REPORTS_DIR, name);
      const stat = fs.statSync(full);
      if (!stat.isFile()) return null;
      return {
        name,
        size: stat.size,
        mtime: stat.mtime.toISOString()
      };
    })
    .filter(Boolean)
    .sort((a, b) => (a.mtime < b.mtime ? 1 : -1));
}

async function getLatestShannonStatus() {
  const pyScript = [
    'import os, json, glob',
    'base = os.path.expanduser("~/.shannon/workspaces")',
    'if not os.path.isdir(base): print(json.dumps({"found": False})); raise SystemExit(0)',
    'dirs = [d for d in glob.glob(os.path.join(base, "*")) if os.path.isdir(d)]',
    'if not dirs: print(json.dumps({"found": False})); raise SystemExit(0)',
    'latest = max(dirs, key=os.path.getmtime)',
    'ws_id = os.path.basename(latest)',
    'sess = {}',
    'sp = os.path.join(latest, ".shannon", "session.json")',
    'if os.path.isfile(sp):',
    '  try: sess = json.load(open(sp, encoding="utf-8"))',
    '  except Exception: pass',
    'agents_dir = os.path.join(latest, ".shannon", "agents")',
    'agents = sorted([os.path.splitext(f)[0] for f in os.listdir(agents_dir)]) if os.path.isdir(agents_dir) else []',
    'deliv_dir = os.path.join(latest, "deliverables")',
    'delivs = []',
    'if os.path.isdir(deliv_dir):',
    '  for f in sorted(os.listdir(deliv_dir)):',
    '    fp = os.path.join(deliv_dir, f)',
    '    if os.path.isfile(fp): delivs.append({"name": f, "size": os.path.getsize(fp), "path": fp})',
    'tail_lines = []',
    'wp = os.path.join(latest, ".shannon", "workflow.log")',
    'if os.path.isfile(wp):',
    '  try:',
    '    lines = open(wp, encoding="utf-8", errors="ignore").read().splitlines()',
    '    tail_lines = lines[-8:]',
    '  except Exception: pass',
    's = sess.get("session", {})',
    'm = sess.get("metrics", {})',
    'd = sess.get("durableScanState", {})',
    'agents_sum = sum((a.get("cost_usd", 0) or 0) for a in (m.get("agents", {}) or {}).values() if isinstance(a, dict))',
    'print(json.dumps({"found": True, "id": ws_id, "status": s.get("status", "unknown"), "webUrl": s.get("webUrl", ""), "repoPath": s.get("repoPath", ""), "createdAt": s.get("createdAt", ""), "completedAt": s.get("completedAt", ""), "durationMs": m.get("total_duration_ms", 0), "costUsd": m.get("total_cost_usd", 0) or agents_sum, "expectedAgents": d.get("expected_agents", []), "startedAgents": agents, "deliverables": delivs, "tail": tail_lines}, ensure_ascii=False))'
  ].join('\n');

  const res = await execPromise('wsl', ['-d', 'Ubuntu', '--', 'python3', '-c', pyScript], { timeout: 10000 });
  if (!res.ok || !res.stdout) {
    return { found: false, error: res.stderr || '无法读取 WSL Shannon 工作区' };
  }
  let info;
  try {
    info = JSON.parse(res.stdout);
  } catch {
    return { found: false, error: '解析 Shannon 状态失败' };
  }
  if (!info.found) return info;

  let liveDurationMs = Number(info.durationMs || 0);
  const createdMs = info.createdAt ? Date.parse(info.createdAt) : 0;
  if ((info.status === 'in-progress' || info.status === 'running') && createdMs > 0) {
    liveDurationMs = Math.max(0, Date.now() - createdMs);
  } else if (liveDurationMs === 0 && createdMs > 0 && info.completedAt) {
    const endMs = Date.parse(info.completedAt);
    if (endMs > createdMs) liveDurationMs = endMs - createdMs;
  }
  info.liveDurationMs = liveDurationMs;

  const rawCfg = loadRawConfig();
  const savedKey = decryptSecret(rawCfg.apiKeyEnc);
  const billing = {
    provider: rawCfg.provider || 'deepseek',
    currency: 'USD',
    currentBalance: null,
    startBalance: null,
    spent: Number(info.costUsd || 0),
    agentCostUsd: Number(info.costUsd || 0),
    isLiveBalance: false
  };
  if (rawCfg.provider === 'deepseek' && savedKey) {
    const bal = await fetchDeepSeekBalance(savedKey);
    if (bal) {
      const costMap = readCostMap();
      if (!costMap[info.id]) {
        const useBaseline = (pendingShannonBaseline && (Date.now() - pendingShannonBaseline.capturedAt < 120000))
          ? pendingShannonBaseline.totalBalance
          : bal.totalBalance;
        costMap[info.id] = {
          currency: bal.currency,
          startBalance: useBaseline,
          recordedAt: new Date().toISOString()
        };
        pendingShannonBaseline = null;
        writeCostMap(costMap);
      }
      const entry = costMap[info.id];
      billing.currency = bal.currency;
      billing.currentBalance = bal.totalBalance;
      billing.startBalance = entry.startBalance;
      billing.spent = Math.max(0, Number((entry.startBalance - bal.totalBalance).toFixed(4)));
      billing.isLiveBalance = true;
    }
  }
  info.billing = billing;

  const synced = [];
  const wslReportsDir = toWslPath(REPORTS_DIR);
  if (wslReportsDir && Array.isArray(info.deliverables) && info.deliverables.length > 0) {
    let changed = false;
    for (const item of info.deliverables) {
      if (!/\.(md|pdf|sarif|json|txt)$/i.test(item.name)) continue;
      const destName = `shannon_${info.id}_${item.name}`.replace(/[^a-zA-Z0-9._-]/g, '_');
      const winDest = path.join(REPORTS_DIR, destName);
      const localSize = fs.existsSync(winDest) ? fs.statSync(winDest).size : -1;
      if (localSize !== item.size) {
        const cpRes = await execPromise('wsl', ['-d', 'Ubuntu', '--', 'cp', '-f', item.path, `${wslReportsDir}/${destName}`], { timeout: 10000 });
        if (cpRes.ok) {
          changed = true;
          synced.push(destName);
        }
      }
    }
    if (changed) {
      broadcast('reports_updated', {});
    }
  }
  info.syncedFiles = synced;
  return info;
}

function mapSeverityRank(level) {
  const rank = { '高危': 1, '中危': 2, '低危': 3, '信息': 4 };
  return rank[level] || 9;
}

function mapNucleiInfo(templateId, rawSeverity) {
  const id = String(templateId || '').toLowerCase();
  const sevMap = { critical: '高危', high: '高危', medium: '中危', low: '低危', info: '信息' };

  const rules = [
    ['strict-transport-security', '中危', '缺少 HSTS 安全标头'],
    ['x-frame-options', '中危', '可框架登录页（缺少 X-Frame-Options 标头）'],
    ['content-security-policy', '低危', '缺少内容安全策略（CSP）标头'],
    ['x-content-type-options', '低危', '缺少 X-Content-Type-Options 标头'],
    ['referrer-policy', '低危', '缺少 Referrer-Policy 标头'],
    ['permissions-policy', '低危', '缺少 Permissions-Policy 标头'],
    ['cross-origin-opener-policy', '低危', '缺少 COOP 跨域隔离标头'],
    ['cross-origin-embedder-policy', '低危', '缺少 COEP 跨域嵌入标头'],
    ['cross-origin-resource-policy', '低危', '缺少 CORP 跨域资源标头'],
    ['x-permitted-cross-domain-policies', '低危', '缺少 X-Permitted-Cross-Domain-Policies 标头'],
    ['nginx-eol', '中危', 'Nginx 组件版本已过生命周期（EOL）'],
    ['nginx-version', '低危', 'Nginx 版本信息暴露'],
    ['waf-detect', '信息', 'WAF 防火墙指纹识别'],
    ['tech-detect', '信息', 'Web 技术栈指纹识别']
  ];

  for (const [key, level, zhName] of rules) {
    if (id.includes(key)) return { level, name: zhName };
  }
  return {
    level: sevMap[String(rawSeverity || '').toLowerCase()] || '信息',
    name: templateId
  };
}

function parseNucleiReport(filePath) {
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  const items = [];
  const re = /^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(.*)$/;
  for (const line of lines) {
    const m = re.exec(line.trim());
    if (!m) continue;
    const [, tplId, , rawSev, addr, extra] = m;
    const mapped = mapNucleiInfo(tplId, rawSev);
    const detail = extra ? extra.trim() : '';
    const loc = detail && detail.length <= 60 ? `${addr} ${detail}` : addr;
    items.push({ level: mapped.level, type: mapped.name, location: loc, source: 'Nuclei' });
  }
  return items;
}

function mapXrayPlugin(pluginName) {
  const p = String(pluginName || '').toLowerCase();
  if (p.includes('sqldet')) return { level: '高危', name: 'SQL 注入' };
  if (p.includes('cmd-injection') || p.includes('rce')) return { level: '高危', name: '远程命令/代码执行' };
  if (p.includes('xxe')) return { level: '高危', name: 'XML 外部实体注入（XXE）' };
  if (p.includes('upload')) return { level: '高危', name: '任意文件上传' };
  if (p.includes('xss')) return { level: '中危', name: '跨站脚本攻击（XSS）' };
  if (p.includes('ssrf')) return { level: '中危', name: '服务端请求伪造（SSRF）' };
  if (p.includes('path-traversal')) return { level: '中危', name: '路径遍历 / 任意文件读取' };
  if (p.includes('redirect')) return { level: '中危', name: '未验证的URL跳转/转发' };
  if (p.includes('crlf')) return { level: '中危', name: 'CRLF 换行注入' };
  if (p.includes('jsonp')) return { level: '中危', name: 'JSONP 敏感信息泄露' };
  if (p.includes('csrf')) return { level: '中危', name: '跨站请求伪造（CSRF）' };
  if (p.includes('brute-force')) return { level: '中危', name: '弱口令 / 暴力破解风险' };
  if (p.includes('dirscan')) return { level: '低危', name: '敏感路径或管理后台暴露' };
  if (p.includes('server-error')) return { level: '低危', name: '服务器报错信息暴露（HTTP 基线）' };
  if (p.includes('baseline')) return { level: '低危', name: 'HTTP 安全基线配置缺陷' };
  if (p.includes('sqli')) return { level: '高危', name: `已知组件 SQL 注入 (${pluginName})` };
  return { level: '中危', name: `xray 检出风险 (${pluginName})` };
}

function parseXrayReport(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const items = [];
  const re = /<script[^>]*>webVulns\.push\(([\s\S]*?)\)<\/script>/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    try {
      const obj = JSON.parse(m[1]);
      const plugin = obj.plugin || 'unknown';
      const mapped = mapXrayPlugin(plugin);
      const rawAddr = obj.detail?.addr || obj.target?.url || '未知地址';
      let cleanLoc = rawAddr;
      try {
        const u = new URL(rawAddr);
        cleanLoc = `${u.origin}${u.pathname}`;
      } catch {}
      items.push({ level: mapped.level, type: mapped.name, location: cleanLoc, source: 'xray' });
    } catch {}
  }
  return items;
}

function parseSemgrepReport(filePath) {
  const items = [];
  try {
    const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (data.engine === 'builtin-static' && Array.isArray(data.results)) {
      for (const r of data.results) {
        items.push({
          level: r.level || '中危',
          type: r.type || r.ruleId || '源码安全隐患',
          location: r.location || '',
          source: '静态源码扫描'
        });
      }
      return items;
    }
    const sevMap = { ERROR: '高危', WARNING: '中危', INFO: '低危' };
    for (const r of data.results || []) {
      const level = sevMap[String(r.extra?.severity || 'WARNING').toUpperCase()] || '中危';
      const msg = r.extra?.message || r.check_id || '源码安全隐患';
      const file = String(r.path || '').replace(/^\/src\/?/, '');
      const line = r.start?.line || 0;
      const loc = line ? `${file}:${line}` : file;
      items.push({ level, type: msg, location: loc, source: 'Semgrep' });
    }
  } catch {}
  return items;
}

function parseShannonReport(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const items = [];
  if (ext === '.sarif') {
    try {
      const sarif = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      const sevMap = { error: '高危', warning: '中危', note: '低危', none: '信息' };
      for (const run of sarif.runs || []) {
        for (const r of run.results || []) {
          const level = sevMap[String(r.level || 'warning').toLowerCase()] || '中危';
          const title = r.ruleId || r.message?.text?.slice(0, 60) || 'AI 实证漏洞';
          const uri = r.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '详见原始 SARIF';
          items.push({ level, type: title, location: uri, source: 'Shannon' });
        }
      }
    } catch {}
    return items;
  }
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const h = /^#{2,3}\s+(.+)$/.exec(line.trim());
    if (h && !/summary|overview|scope|table of contents|methodology/i.test(h[1])) {
      const title = h[1].trim();
      let level = '中危';
      if (/critical|high|sqli|rce|command|auth/i.test(title)) level = '高危';
      else if (/low|info/i.test(title)) level = '低危';
      items.push({ level, type: title, location: path.basename(filePath), source: 'Shannon' });
    }
  }
  return items;
}

function renderSummaryHtml(meta, rows, counts) {
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const badgeClass = (lv) => {
    if (lv === '高危') return 'sev-high';
    if (lv === '中危') return 'sev-med';
    if (lv === '低危') return 'sev-low';
    return 'sev-info';
  };
  const trs = rows.length
    ? rows.map((r, i) => `
      <tr>
        <td>${i + 1}</td>
        <td><span class="sev ${badgeClass(r.level)}">${esc(r.level)}</span></td>
        <td>${esc(r.type)}</td>
        <td>${esc(r.location)}</td>
        <td>${esc(r.source)}</td>
      </tr>`).join('')
    : '<tr><td colspan="5" style="text-align:center;color:#64748b;">未检出漏洞</td></tr>';

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<title>中文综合漏洞扫描汇总报告</title>
<style>
  body { font-family: "Microsoft YaHei", -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 32px auto; max-width: 1180px; padding: 0 20px; line-height: 1.6; }
  h1 { font-size: 22px; border-bottom: 2px solid #2563eb; padding-bottom: 8px; }
  .meta-box { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px 18px; margin: 14px 0; font-size: 14px; }
  .meta-box p { margin: 4px 0; }
  .stats { display: flex; gap: 12px; flex-wrap: wrap; margin: 12px 0; }
  .stat { padding: 6px 14px; border-radius: 999px; font-size: 13px; font-weight: 600; }
  .sev { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }
  .sev-high { background: #fee2e2; color: #b91c1c; }
  .sev-med { background: #ffedd5; color: #c2410c; }
  .sev-low { background: #dbeafe; color: #1d4ed8; }
  .sev-info { background: #e2e8f0; color: #475569; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; background: #fff; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
  th, td { border: 1px solid #cbd5e1; padding: 10px 12px; text-align: left; font-size: 13px; vertical-align: top; word-break: break-all; }
  th { background: #1e293b; color: #fff; font-weight: 600; }
  tr:nth-child(even) td { background: #f8fafc; }
</style>
</head>
<body>
  <h1>中文综合漏洞扫描汇总报告</h1>
  <div class="meta-box">
    <p><strong>扫描时间：</strong>${esc(meta.scanTime)}</p>
    <p><strong>目标网址：</strong>${esc(meta.targetUrl)}</p>
    <p><strong>源码地址：</strong>${esc(meta.sourceDir)}</p>
    <p><strong>数据来源：</strong>${esc(meta.sourceFiles.join('、'))}</p>
  </div>
  <div class="stats">
    <span class="stat sev-high">高危：${counts['高危']}</span>
    <span class="stat sev-med">中危：${counts['中危']}</span>
    <span class="stat sev-low">低危：${counts['低危']}</span>
    <span class="stat sev-info">信息：${counts['信息']}</span>
  </div>
  <table>
    <thead>
      <tr>
        <th style="width:60px;">序号</th>
        <th style="width:80px;">级别</th>
        <th style="width:280px;">漏洞类型</th>
        <th>漏洞位置（接口/页面/文件）</th>
        <th style="width:90px;">来源工具</th>
      </tr>
    </thead>
    <tbody>${trs}</tbody>
  </table>
</body>
</html>`;
}

async function generateChineseSummary(params) {
  const { targetUrl, sourceDir, selectedFiles } = params;

  await getLatestShannonStatus().catch(() => null);
  const allReports = listReports().filter((r) => !r.name.startsWith('中文综合汇总报告_') && r.size > 0);

  let targetFiles = [];
  if (Array.isArray(selectedFiles) && selectedFiles.length > 0) {
    targetFiles = selectedFiles
      .map((f) => path.basename(String(f)))
      .filter((name) => {
        const p = path.resolve(REPORTS_DIR, name);
        return p.startsWith(REPORTS_DIR + path.sep) && fs.existsSync(p) && fs.statSync(p).size > 0;
      });
  } else {
    const latestNuclei = allReports.find((r) => /^nuclei_.*\.txt$/i.test(r.name));
    const latestXray = allReports.find((r) => /^xray_.*\.html$/i.test(r.name));
    const latestStatic = allReports.find((r) => /^(static|semgrep)_.*\.json$/i.test(r.name));
    const latestShannon = allReports.find((r) => /^shannon_.*\.(sarif|md)$/i.test(r.name));
    targetFiles = [latestNuclei?.name, latestXray?.name, latestStatic?.name, latestShannon?.name].filter(Boolean);
  }

  if (targetFiles.length === 0) {
    throw new Error('reports 目录中暂无可用的非空扫描报告');
  }

  const rawItems = [];
  for (const name of targetFiles) {
    const full = path.join(REPORTS_DIR, name);
    if (/^nuclei_/i.test(name) || name.endsWith('.txt')) {
      rawItems.push(...parseNucleiReport(full));
    } else if (/^xray_/i.test(name) || name.endsWith('.html')) {
      rawItems.push(...parseXrayReport(full));
    } else if (/^(static|semgrep)_/i.test(name) && name.endsWith('.json')) {
      rawItems.push(...parseSemgrepReport(full));
    } else if (/^shannon_/i.test(name) || name.endsWith('.sarif') || name.endsWith('.md')) {
      rawItems.push(...parseShannonReport(full));
    }
  }

  const dedupMap = new Map();
  for (const item of rawItems) {
    const key = `${item.level}|${item.type}|${item.location}`;
    if (!dedupMap.has(key)) {
      dedupMap.set(key, item);
    } else {
      const existing = dedupMap.get(key);
      if (!existing.source.includes(item.source)) {
        existing.source = `${existing.source}, ${item.source}`;
      }
    }
  }

  const groupMap = new Map();
  const collapsed = [];
  for (const item of dedupMap.values()) {
    if (item.source === 'xray' && item.level === '低危') {
      const gk = `${item.level}|${item.type}`;
      if (!groupMap.has(gk)) groupMap.set(gk, []);
      groupMap.get(gk).push(item);
    } else {
      collapsed.push(item);
    }
  }
  for (const [, list] of groupMap.entries()) {
    if (list.length > 5) {
      collapsed.push({
        level: list[0].level,
        type: list[0].type,
        location: `${list[0].location} 等共 ${list.length} 个探测路径（已自动折叠同类基线项）`,
        source: 'xray'
      });
    } else {
      collapsed.push(...list);
    }
  }

  const rows = collapsed.sort((a, b) => mapSeverityRank(a.level) - mapSeverityRank(b.level));
  const counts = { '高危': 0, '中危': 0, '低危': 0, '信息': 0 };
  for (const r of rows) {
    if (counts[r.level] !== undefined) counts[r.level] += 1;
  }

  const scanTime = new Date().toLocaleString('zh-CN', { hour12: false });
  const meta = {
    scanTime,
    targetUrl: targetUrl || '未填写',
    sourceDir: sourceDir || '未填写',
    sourceFiles: targetFiles
  };

  const mdLines = [
    '# 中文综合漏洞扫描汇总报告',
    '',
    `- **扫描时间**：${meta.scanTime}`,
    `- **目标网址**：${meta.targetUrl}`,
    `- **源码地址**：${meta.sourceDir}`,
    `- **统计概览**：高危 ${counts['高危']} | 中危 ${counts['中危']} | 低危 ${counts['低危']} | 信息 ${counts['信息']}`,
    '',
    '| 序号 | 级别 | 漏洞类型 | 漏洞位置（接口/页面/文件） | 来源工具 |',
    '| :---: | :---: | :--- | :--- | :---: |',
    ...rows.map((r, i) => `| ${i + 1} | ${r.level} | ${r.type.replace(/\|/g, '/')} | ${r.location.replace(/\|/g, '/')} | ${r.source} |`)
  ];

  const ts = getTimestamp();
  const mdFile = `中文综合汇总报告_${ts}.md`;
  const htmlFile = `中文综合汇总报告_${ts}.html`;
  fs.writeFileSync(path.join(REPORTS_DIR, mdFile), mdLines.join('\n'), 'utf8');
  fs.writeFileSync(path.join(REPORTS_DIR, htmlFile), renderSummaryHtml(meta, rows, counts), 'utf8');

  emitLog('success', `[本地汇总] 零 AI 费用完成，共归档 ${rows.length} 项（高危 ${counts['高危']} / 中危 ${counts['中危']} / 低危 ${counts['低危']} / 信息 ${counts['信息']}）：reports/${htmlFile}`);
  broadcast('reports_updated', {});
  return { ok: true, mdFile, htmlFile, sourceFiles: targetFiles, counts, total: rows.length };
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || '/', `http://${HOST}:${PORT}`);
  const pathname = reqUrl.pathname;

  if (req.method === 'GET' && pathname === '/') {
    const htmlPath = path.join(__dirname, 'index.html');
    const html = fs.readFileSync(htmlPath, 'utf8').replaceAll('__CSRF_TOKEN__', SESSION_TOKEN);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(html);
    return;
  }

  if (req.method === 'GET' && pathname === '/api/status') {
    const status = await getEnvironmentStatus();
    sendJson(res, 200, status);
    return;
  }

  if (req.method === 'GET' && pathname === '/api/config') {
    sendJson(res, 200, getSafePublicConfig());
    return;
  }

  if (req.method === 'POST' && pathname === '/api/config') {
    if (!checkCsrf(req, res)) return;
    let body;
    try {
      body = await readJsonBody(req);
    } catch (e) {
      sendJson(res, 400, { error: e.message });
      return;
    }
    const saved = saveLocalConfig(body);
    emitLog('info', '[配置] 已更新并加密保存至本地 config.local.json');
    sendJson(res, 200, saved);
    return;
  }

  if (req.method === 'GET' && pathname === '/api/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive'
    });
    res.write(`event: state\ndata: ${JSON.stringify({ running: Boolean(activeRun) })}\n\n`);
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
    return;
  }

  if (req.method === 'GET' && pathname === '/api/reports') {
    sendJson(res, 200, { reports: listReports() });
    return;
  }

  if (req.method === 'GET' && pathname === '/api/shannon/status') {
    const shannonStatus = await getLatestShannonStatus();
    sendJson(res, 200, shannonStatus);
    return;
  }

  if (req.method === 'POST' && pathname === '/api/shannon/sync-reports') {
    if (!checkCsrf(req, res)) return;
    const shannonStatus = await getLatestShannonStatus();
    sendJson(res, 200, { ok: true, syncedFiles: shannonStatus.syncedFiles || [], deliverables: shannonStatus.deliverables || [] });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/shannon/terminate') {
    if (!checkCsrf(req, res)) return;
    const st = await getLatestShannonStatus();
    if (!st.found || !st.id) {
      sendJson(res, 404, { error: '未找到可终止的 Shannon 工作区' });
      return;
    }
    const termRes = await execPromise('wsl', [
      '-d', 'Ubuntu', '--', 'docker', 'exec', 'shannon-temporal',
      'temporal', 'workflow', 'terminate', '-w', st.id, '--reason', 'Terminated by user from WebUI'
    ], { timeout: 10000 });
    if (!termRes.ok) {
      sendJson(res, 400, { error: termRes.stderr || '终止失败（可能任务已结束）' });
      return;
    }
    emitLog('error', `[Shannon] 已手动终止后台工作流: ${st.id}`);
    sendJson(res, 200, { ok: true, id: st.id });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/reports/summarize') {
    if (!checkCsrf(req, res)) return;
    let body;
    try {
      body = await readJsonBody(req);
    } catch (e) {
      sendJson(res, 400, { error: e.message });
      return;
    }
    try {
      const result = await generateChineseSummary(body);
      sendJson(res, 200, result);
    } catch (e) {
      emitLog('error', `[汇总报告] ${e.message}`);
      sendJson(res, 400, { error: e.message });
    }
    return;
  }

  if (req.method === 'GET' && pathname.startsWith('/api/reports/')) {
    const rawName = decodeURIComponent(pathname.slice('/api/reports/'.length));
    const safeName = path.basename(rawName);
    const fullPath = path.resolve(REPORTS_DIR, safeName);
    if (!fullPath.startsWith(REPORTS_DIR + path.sep) || !fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'Report not found' });
      return;
    }
    const ext = path.extname(safeName).toLowerCase();
    const mimeMap = {
      '.html': 'text/html; charset=utf-8',
      '.htm': 'text/html; charset=utf-8',
      '.txt': 'text/plain; charset=utf-8',
      '.md': 'text/markdown; charset=utf-8',
      '.json': 'application/json; charset=utf-8',
      '.pdf': 'application/pdf'
    };
    res.writeHead(200, { 'Content-Type': mimeMap[ext] || 'application/octet-stream' });
    fs.createReadStream(fullPath).pipe(res);
    return;
  }

  if (req.method === 'POST' && pathname === '/api/pick-folder') {
    if (!checkCsrf(req, res)) return;
    const psScript = [
      'Add-Type -AssemblyName System.Windows.Forms;',
      '$d = New-Object System.Windows.Forms.FolderBrowserDialog;',
      '$d.Description = "Select Source Code Root Directory";',
      `$d.SelectedPath = "${BASE_DIR.replace(/\\/g, '\\\\')}";`,
      'if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath }'
    ].join(' ');
    const result = await execPromise('powershell', ['-NoProfile', '-STA', '-Command', psScript], { timeout: 120000 });
    sendJson(res, 200, { path: result.stdout || '' });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/launch-gui') {
    if (!checkCsrf(req, res)) return;
    let body;
    try {
      body = await readJsonBody(req);
    } catch (e) {
      sendJson(res, 400, { error: e.message });
      return;
    }
    const tool = body.tool;
    if (tool === 'zap') {
      const zapBat = path.join(BASE_DIR, 'zap', 'ZAP_2.17.1', 'zap.bat');
      if (!fs.existsSync(zapBat)) return sendJson(res, 404, { error: 'zap.bat 不存在（绿色精简包不含 ZAP，请自行下载解压至 zap\\）' });
      const env = { ...process.env };
      if (JDK_HOME) {
        env.JAVA_HOME = JDK_HOME;
        env.PATH = `${JDK_HOME}\\bin;${process.env.PATH}`;
      }
      spawn('cmd.exe', ['/c', zapBat], {
        cwd: path.dirname(zapBat),
        detached: true,
        stdio: 'ignore',
        env
      }).unref();
      emitLog('info', '[GUI] 已启动 OWASP ZAP 桌面端');
      return sendJson(res, 200, { ok: true });
    }
    if (tool === 'yakit') {
      const yakitExe = path.join(BASE_DIR, 'yakit', 'Yakit.exe');
      if (!fs.existsSync(yakitExe)) return sendJson(res, 404, { error: 'Yakit.exe 不存在' });
      spawn(yakitExe, [], { cwd: path.dirname(yakitExe), detached: true, stdio: 'ignore' }).unref();
      emitLog('info', '[GUI] 已启动 Yakit 桌面端');
      return sendJson(res, 200, { ok: true });
    }
    if (tool === 'reports') {
      spawn('explorer.exe', [REPORTS_DIR], { detached: true, stdio: 'ignore' }).unref();
      return sendJson(res, 200, { ok: true });
    }
    sendJson(res, 400, { error: 'Unknown GUI tool' });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/scan/start') {
    if (!checkCsrf(req, res)) return;
    if (activeRun) {
      sendJson(res, 409, { error: '已有扫描任务正在运行中' });
      return;
    }
    let body;
    try {
      body = await readJsonBody(req);
    } catch (e) {
      sendJson(res, 400, { error: e.message });
      return;
    }
    const tools = body.tools || {};
    if (!body.shannonValidateOnly && !tools.nuclei && !tools.radXray && !tools.shannon && !tools.semgrep && !tools.staticScan) {
      sendJson(res, 400, { error: '请至少勾选一个扫描引擎' });
      return;
    }
    const needsUrl = body.shannonValidateOnly || tools.nuclei || tools.radXray || tools.shannon;
    const validUrl = validateTargetUrl(body.targetUrl);
    if (needsUrl && !validUrl) {
      sendJson(res, 400, { error: '请输入合法的 http:// 或 https:// 测试环境网址' });
      return;
    }

    const storedRaw = loadRawConfig();
    const resolvedApiKey = String(body.apiKey || '').trim() || decryptSecret(storedRaw.apiKeyEnc);
    saveLocalConfig({
      targetUrl: validUrl || String(body.targetUrl || '').trim(),
      sourceDir: String(body.sourceDir || '').trim() || storedRaw.sourceDir,
      provider: body.provider || storedRaw.provider,
      modelId: body.modelId || storedRaw.modelId,
      baseUrl: body.baseUrl !== undefined ? body.baseUrl : storedRaw.baseUrl,
      apiKey: body.apiKey
    });

    sendJson(res, 200, { ok: true });
    executeScanPipeline({
      targetUrl: validUrl || String(body.targetUrl || '').trim(),
      cookie: String(body.cookie || '').trim(),
      sourceDir: String(body.sourceDir || '').trim(),
      tools,
      staticEngine: String(body.staticEngine || storedRaw.staticEngine || 'builtin'),
      shannonValidateOnly: Boolean(body.shannonValidateOnly),
      provider: String(body.provider || storedRaw.provider || 'deepseek').trim(),
      modelId: String(body.modelId || storedRaw.modelId || 'deepseek-chat').trim(),
      baseUrl: String(body.baseUrl !== undefined ? body.baseUrl : (storedRaw.baseUrl || '')).trim(),
      apiKey: resolvedApiKey
    });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/scan/stop') {
    if (!checkCsrf(req, res)) return;
    if (!activeRun) {
      sendJson(res, 200, { ok: true, message: '当前无运行中的任务' });
      return;
    }
    activeRun.cancelled = true;
    emitLog('error', '正在终止扫描进程...');
    for (const child of activeRun.currentChildren) {
      await killProcessTree(child);
    }
    await execPromise('wsl', ['-d', 'Ubuntu', '--', 'docker', 'rm', '-f', 'webui_semgrep_active'], { timeout: 5000 }).catch(() => null);
    sendJson(res, 200, { ok: true });
    return;
  }

  sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, HOST, () => {
  console.log(`Security Scanner Console running at http://${HOST}:${PORT}/`);
});
