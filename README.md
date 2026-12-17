# Web 安全扫描统一控制台

面向研发与安全自查的本地化 **Web 安全扫描与静态审计集成控制台**。零外部 npm 依赖、免 Docker 即可开箱运行静态源码扫描 + 动态黑盒漏扫 + 本地零 AI 中文分级汇总报告，并支持按需接入 `Shannon` AI 深度渗透与 `OWASP ZAP` / `Yakit`。

---

## 核心特性

- **极速静态源码审计（免 Docker · 秒级）**：纯原生规则引擎扫描 Java / Vue / JS / XML / YML，几秒内覆盖 MyBatis `${}` SQL 注入、JDBC 拼接、命令注入、XXE、DOM XSS / `v-html`、硬编码密钥/密码、日志隐私泄露、ReDoS 等 15 类源码缺陷。
- **自动化动态黑盒漏扫**：联动 **Nuclei**（暴露面/安全头/CVE）与 **长亭 rad + xray**（Edge 驱动 Vue/SPA 路由爬取 + 注入/XSS/SSRF/基线）。
- **零 AI 本地中文汇总报告**：无需大模型 API Key、零 Token 费用，自动去重、折叠同类基线刷屏项，并按 **高危 / 中危 / 低危 / 信息** 输出中文 HTML 与 Markdown 报表。
- **本机加密配置持久化**：AI 模型与常用路径加密保存于 `webui/config.local.json`（AES-256-GCM），重启控制台自动加载，打包分享时自动剔除。
- **可选 AI 自主渗透（Shannon）**：支持在 WSL2 + Docker Desktop 环境下启用 DeepSeek / Claude / OpenAI 源码+网址联动攻击验证。

---

## 快速上手（2 种方式）

### 方式一：绿色便携压缩包（推荐分享给同事，解压即用）

1. 确保电脑已安装 **Node.js 18+**（[nodejs.org](https://nodejs.org/)）与 Edge/Chrome 浏览器。
2. 解压后，双击根目录下的 **`启动安全扫描控制台.bat`**，浏览器会自动打开 `http://127.0.0.1:18888`。
3. 填入测试环境网址和源码目录，点击 **「开始联动扫描」**；扫完去 **「报告中心」** 点 **「一键生成中文综合汇总报告」** 即可。

### 方式二：从 GitHub 克隆部署

```bash
git clone <你的仓库地址> 安全扫描
cd 安全扫描
```

1. 按 [README_部署与使用手册.md](README_部署与使用手册.md) 中的官方下载清单，将 `nuclei`、`xray`、`rad`（以及可选的 `zap`、`yakit`）放入 `downloads\` 目录。
2. 运行一键校验与解压脚本：
   ```powershell
   powershell -ExecutionPolicy Bypass -File "scripts\01_verify_and_extract.ps1"
   ```
3. 双击 **`启动安全扫描控制台.bat`** 即可使用。

---

## 安全与使用红线

- **严禁扫描生产环境**：所有动态主动扫描仅限用于测试或预发环境。
- **防杀毒误拦**：若运行长亭 `rad` 时被 Windows Defender 拦截，请将本工具目录加入病毒和威胁防护排除项。
- **一键打包分享**：运行 `scripts\04_pack_portable.ps1` 可自动剔除个人配置与历史报告，生成干净的绿色便携 `.zip` 分享包。
