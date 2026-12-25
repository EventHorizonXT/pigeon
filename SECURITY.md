# 安全策略与漏洞披露指南（Security Policy）

感谢你关注 **密鸽（Pigeon）** 的安全性。我们非常重视来自安全研究者与开源社区的负责任披露。

---

## 支持的版本

密鸽采用 **CalVer 日期版本号**（`YY.M.D` 为常规版本，`YY.M.D-fixN` 为安全修复版本）：

| 版本 | 是否接受安全修复 |
| :--- | :---: |
| 最新正式版及 `main` 分支 | ✅ 是 |
| 历史旧版本 | ❌ 否（请升级至最新版本） |

---

## 如何私密报告安全漏洞

**请勿在公开 GitHub Issue、Pull Request 或社区讨论区直接公开尚未修复的高危安全漏洞细节。**

请通过以下私密渠道提交报告：
1. **优先方式**：使用 GitHub 仓库的 **Private Vulnerability Reporting**（点击仓库顶部 **Security → Advisories → Report a vulnerability**）。
2. 请在报告中尽可能包含：
   - 受影响的组件与版本（客户端平台 / `pigeon-core` / `pigeon-relay` / `pigeon-room`）；
   - 漏洞原理、触发条件与影响范围；
   - 最小可复现步骤、PoC 或测试向量；
   - 如有建议的修复思路也欢迎一并附上。

### 响应与处理预期
- **首次确认**：原则上在 **72 小时内** 确认收到报告并同步初步评估；
- **修复与发版**：确认成立的 P0/P1 安全问题将优先修复，并通过 `-fixN` 安全补丁版本即时发布；
- **致谢与公开**：在补丁发布并留出合理升级窗口后，我们将发布安全通告并在征得你同意后予以致谢。

---

## 核验官方发行包完整性与构建溯源

密鸽所有 6 平台正式发行包均由 GitHub Actions 公开工作流自动构建。下载任意安装包后，建议按以下两步验证：

### 1. 核验 SHA-256 校验和
从对应 Release 页面同时下载安装包与 `SHA256SUMS.txt`：

```bash
# macOS / Linux
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
# 或
sha256sum -c SHA256SUMS.txt --ignore-missing
```

（在 macOS / Windows / Linux / Android 客户端内使用**应用内更新**时，客户端会自动基于 GitHub 官方 Release API 返回的预期摘要在下载与安装前执行双次常量时间 SHA-256 校验。）

### 2. 核验 GitHub SLSA 构建溯源证明（Artifact Attestations）
自 `v26.12.27-fix1` 之后发布的正式版本起，所有发行产物均附带 GitHub Artifact Attestations。安装 [GitHub CLI (`gh`)](https://cli.github.com/) 后，请锁定官方发布工作流进行验证（将 `<tag>` 替换为实际下载版本号）：

```bash
gh attestation verify Pigeon_<tag>_macos_arm64.dmg \
  --repo EventHorizonXT/pigeon \
  --signer-workflow EventHorizonXT/pigeon/.github/workflows/release.yml \
  --deny-self-hosted-runners
```

---

## 安全使用提醒

- **妥善保管完整加密备份**：密鸽没有任何云端账号或密码找回机制，请在设置中导出 `.pigeon.json` 完整加密备份并离线保存；
- **核对 60 位安全码 v2**：首次添加重要联系人后，请通过语音或当面核对 60 位安全码并标记「已验证」，防范中继侧中间人替换公钥；
- 更多安全边界与已知局限请参阅 [THREAT_MODEL.md](THREAT_MODEL.md)。
