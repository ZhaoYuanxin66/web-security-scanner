import fs from 'node:fs';
import path from 'node:path';

const SKIP_DIRS = new Set([
  'node_modules', 'target', 'dist', '.git', 'logs',
  '.vscode', '.idea', '.playwright', '.shannon', 'build', 'out'
]);

const ALLOWED_EXTS = new Set([
  '.java', '.xml', '.yml', '.yaml', '.properties', '.vue', '.js', '.ts'
]);

const RULES = [
  {
    id: 'java-jdbc-sqli-concat',
    level: '高危',
    type: 'SQL 注入风险：JDBC 语句存在字符串拼接',
    exts: ['.java'],
    regex: /\.(?:executeQuery|executeUpdate|execute)\s*\([^)\n]*\+[^)\n]*\)/
  },
  {
    id: 'mybatis-dollar-sqli',
    level: '高危',
    type: '二阶/一阶 SQL 注入风险：MyBatis XML 使用了 ${} 字符串拼接，应改为 #{}',
    fileMatch: (rel) => /mapper/i.test(rel) && rel.toLowerCase().endsWith('.xml'),
    regex: /\$\{[a-zA-Z0-9_.]+\}/
  },
  {
    id: 'java-cmd-injection',
    level: '高危',
    type: '命令注入风险：直接执行外部系统命令',
    exts: ['.java'],
    regex: /(?:Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\()/
  },
  {
    id: 'java-xxe-unsafe',
    level: '高危',
    type: 'XXE 风险：XML 解析器未确认禁用外部实体',
    exts: ['.java'],
    regex: /(?:DocumentBuilderFactory|SAXParserFactory)\.newInstance\s*\(/
  },
  {
    id: 'java-jdbc-conn-injection',
    level: '高危',
    type: '连接字符串注入风险：动态拼接 JDBC 连接串',
    exts: ['.java'],
    regex: /DriverManager\.getConnection\s*\([^\n)]*\+[^\n)]*\)/
  },
  {
    id: 'js-dom-xss-eval',
    level: '高危',
    type: '客户端 DOM XSS / 代码注入风险：使用危险 HTML 注入或动态执行',
    exts: ['.js', '.ts', '.vue'],
    regex: /(?:\.innerHTML\s*=|\beval\s*\(|new\s+Function\s*\()/
  },
  {
    id: 'vue-vhtml-xss',
    level: '高危',
    type: '客户端 DOM XSS 风险：Vue 模板使用 v-html 直接渲染未过滤内容',
    exts: ['.vue'],
    regex: /\bv-html\s*=/
  },
  {
    id: 'hardcoded-secret-code',
    level: '中危',
    type: '硬编码密钥/密码风险：源码中存在疑似明文密钥或口令',
    exts: ['.java', '.js', '.ts'],
    regex: /\b(?:secretKey|appSecret|privateKey|apiKey|password)\s*=\s*"[A-Za-z0-9!@#$%^&*_\-]{8,64}"/i
  },
  {
    id: 'config-hardcoded-password',
    level: '中危',
    type: '连接字符串/配置中的硬编码密码风险：请确认是否已做加密脱敏（如 ENC 密文）',
    exts: ['.yml', '.yaml', '.properties'],
    regex: /^\s*(?:spring\.datasource\.password|spring\.redis\.password|password|pwd)\s*[:=]\s*[^\s#\n]{4,}/i,
    notRegex: /(?:^\s*#|ENC\(|\$\{)/
  },
  {
    id: 'java-log-privacy-leak',
    level: '中危',
    type: '侵犯隐私权风险：后台日志疑似直接输出身份证号/手机号/密码等敏感字段',
    exts: ['.java'],
    regex: /\b(?:log|logger)\.(?:info|debug|warn|error)\([^\n)]*(?:idCard|sfzh|phone|mobile|password|passwd)[^\n)]*\)/i
  },
  {
    id: 'java-path-traversal',
    level: '中危',
    type: '输入路径未规范化 / 绝对路径传输风险：文件操作存在外部路径拼接',
    exts: ['.java'],
    regex: /(?:new\s+File\s*\([^\n)]*\+[^\n)]*\)|Paths\.get\s*\([^\n)]*,[^\n)]*\))/
  },
  {
    id: 'redos-nested-quantifier',
    level: '中危',
    type: '潜在 ReDoS 正则拒绝服务风险：正则包含嵌套量词',
    exts: ['.java', '.js', '.ts'],
    regex: /Pattern\.compile\("[^"\n]*[+*][^"\n]*[+*][^"\n]*"\)/
  },
  {
    id: 'cookie-httponly-disabled',
    level: '中危',
    type: '配置中的 HttpOnlyCookies 风险：显式禁用了 HttpOnly 属性',
    exts: ['.java', '.yml', '.yaml', '.properties', '.xml'],
    regex: /(?:setHttpOnly\s*\(\s*false\s*\)|http-only\s*:\s*false)/i
  },
  {
    id: 'java-open-redirect',
    level: '中危',
    type: '未验证的转发/重定向风险',
    exts: ['.java'],
    regex: /\.sendRedirect\s*\(/
  },
  {
    id: 'java-error-exposure',
    level: '低危',
    type: '通过错误信息暴露的信息：直接输出异常堆栈',
    exts: ['.java'],
    regex: /\.printStackTrace\s*\(/
  }
];

export async function runBuiltinStaticScan(sourceDir, outFilePath, onLog) {
  if (!sourceDir || !fs.existsSync(sourceDir)) {
    throw new Error('请选择有效的本地源码目录后再运行静态扫描');
  }

  const startAt = Date.now();
  const results = [];
  let scannedFiles = 0;

  function scanFile(fullPath, relPath) {
    const ext = path.extname(relPath).toLowerCase();
    const applicable = RULES.filter((r) => {
      if (r.fileMatch) return r.fileMatch(relPath);
      return r.exts && r.exts.includes(ext);
    });
    if (applicable.length === 0) return;

    let content;
    try {
      content = fs.readFileSync(fullPath, 'utf8');
    } catch {
      return;
    }

    scannedFiles += 1;
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line || line.length > 2000) continue;
      for (const rule of applicable) {
        if (rule.regex.test(line)) {
          if (rule.notRegex && rule.notRegex.test(line)) continue;
          results.push({
            ruleId: rule.id,
            level: rule.level,
            type: rule.type,
            location: `${relPath.replace(/\\/g, '/')}:${i + 1}`
          });
        }
      }
    }
  }

  function walk(curDir, relDir) {
    const entries = fs.readdirSync(curDir, { withFileTypes: true });
    for (const ent of entries) {
      const name = ent.name;
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(name)) continue;
        walk(path.join(curDir, name), relDir ? path.join(relDir, name) : name);
      } else if (ent.isFile()) {
        const lower = name.toLowerCase();
        if (lower.endsWith('.min.js') || lower.endsWith('.map')) continue;
        const ext = path.extname(lower);
        if (!ALLOWED_EXTS.has(ext)) continue;
        const fullPath = path.join(curDir, name);
        try {
          if (fs.statSync(fullPath).size > 1024 * 1024) continue;
        } catch {
          continue;
        }
        const relPath = relDir ? path.join(relDir, name) : name;
        scanFile(fullPath, relPath);
      }
    }
  }

  if (onLog) onLog('info', `[静态源码扫描] 正在使用免 Docker 极速引擎扫描: ${sourceDir}`);
  walk(sourceDir, '');
  const elapsedMs = Date.now() - startAt;

  const payload = {
    engine: 'builtin-static',
    sourceDir,
    scannedFiles,
    elapsedMs,
    results
  };
  fs.writeFileSync(outFilePath, JSON.stringify(payload, null, 2), 'utf8');
  if (onLog) {
    onLog('success', `[静态源码扫描] 完成：扫描 ${scannedFiles} 个源码文件，耗时 ${(elapsedMs / 1000).toFixed(2)}s，发现 ${results.length} 项。`);
  }
  return payload;
}
