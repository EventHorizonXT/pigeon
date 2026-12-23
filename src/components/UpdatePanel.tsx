import React from "react";
import { formatFileSize } from "../lib/fileTransfer";
import { openExternalUrl } from "../lib/platform";
import { useStore } from "../lib/store";
import { APP_VERSION, isSecurityRelease, selectPlatformAssets, type ReleaseAsset } from "../lib/updater";
import { CopyButton, Icon, Spinner, Switch, primaryBtnCls, secondaryBtnCls } from "./common";
import { PIGEON_GITHUB_OWNER, PIGEON_GITHUB_REPO, PIGEON_GITHUB_REPO_NAME } from "../lib/roomInvite";

const labels = {
  android: "Android", macos: "macOS", windows: "Windows", linux: "Linux",
  ios: "iOS", harmony: "HarmonyOS", web: "Web / PWA",
};

function installTip(name: string) {
  if (name.endsWith(".apk")) return "下载后打开 APK，按系统提示安装。";
  if (name.endsWith(".dmg")) return "打开磁盘映像，将密鸽拖入「应用程序」。";
  if (name.endsWith(".ipa")) return "未签名安装包，请使用 AltStore、Sideloadly 或 Xcode 重签安装。";
  if (name.endsWith(".tar.gz")) return "用 Xcode 打开归档并签名安装。";
  if (name.endsWith(".AppImage")) return "赋予 AppImage 执行权限后打开。";
  if (name.endsWith(".deb") || name.endsWith(".rpm")) return "使用系统软件包管理器安装。";
  if (name.includes("_harmony_")) return "请在 DevEco Studio 中完成签名后安装。";
  if (name.endsWith(".zip")) return "自部署时解压并替换站点文件。浏览器用户可等待站点更新后刷新。";
  return "下载完成后打开安装程序，按提示安装。";
}

function Installer({ asset }: { asset: ReleaseAsset }) {
  const { toast } = useStore();
  return (
    <div className="update-installer">
      <strong>{asset.name}</strong> <span className="whitespace-nowrap text-muted">· {formatFileSize(asset.size)}</span>
      {asset.sha256 ? (
        <div className="mt-2">
          <div className="update-row">
            <span className="hint">预期 SHA-256</span>
            <CopyButton text={asset.sha256} label="复制 SHA-256" iconOnly />
          </div>
          <code className="text-xs text-body">{asset.sha256}</code>
        </div>
      ) : <p className="hint">发布方未提供 SHA-256</p>}
      <p className="hint my-2">{installTip(asset.name)}</p>
      <button className={primaryBtnCls} onClick={() => void openExternalUrl(asset.url).catch(() => toast("无法打开下载链接", "error"))}>
        下载安装包
      </button>
    </div>
  );
}

export default function UpdatePanel() {
  const { updates, settings, setSetting, unlocked, toast } = useStore();
  if (!unlocked || !updates) return null;
  const { platform, loading, release, error, newer, waiting, badge } = updates;
  const [primary, ...alternates] = newer && platform ? selectPlatformAssets(newer, platform) : [];
  const onSaveError = () => toast("更新设置保存失败，请重试", "error");
  return (
    <div className="update-panel">
      <div className="update-row">
        <div>
          <strong>密鸽 v{APP_VERSION}</strong>
          <p className="hint">{platform ? [
            labels[platform.os], platform.arch, platform.browser && platform.os !== "web" && "Web / PWA",
          ].filter(Boolean).join(" · ") : "系统信息暂不可用"}</p>
        </div>
        <button type="button" className={secondaryBtnCls} disabled={loading} onClick={updates.check}>
          {loading && <Spinner />}
          {loading ? "正在检查…" : "检查更新"}
        </button>
      </div>
      <div className="protection-card">
        <Switch
          label="解锁后自动检查更新"
          description="仅解锁后向 GitHub Releases 查询最新版本号，不上传任何身份或聊天数据。"
          checked={settings.autoCheckUpdates}
          onChange={(next) => void setSetting("autoCheckUpdates", next).catch(onSaveError)}
        />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-linen/60 px-3.5 py-2.5 text-[0.8125rem] text-body">
        <span>开源代码与发行包</span>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            className={secondaryBtnCls + " min-h-8 px-2.5 py-1 text-xs"}
            onClick={() => void openExternalUrl(PIGEON_GITHUB_REPO).catch(() => toast("无法打开 GitHub 仓库", "error"))}
          >
            <Icon name="star" size={14} />
            GitHub 仓库
            <Icon name="externalLink" size={13} />
          </button>
          <CopyButton
            text={PIGEON_GITHUB_REPO}
            label={`${PIGEON_GITHUB_OWNER}/${PIGEON_GITHUB_REPO_NAME}`}
            title="复制 GitHub 仓库地址"
          />
        </div>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {!error && !loading && release && !newer && <p role="status" className="text-safe">已是最新版本</p>}
      {waiting && <button className={primaryBtnCls} onClick={updates.apply}>立即刷新应用新版</button>}
      {newer && (
        <div className="space-y-3" key={newer.tag}>
          <div className="update-row" role="status">
            <strong className="rounded-md bg-sage px-2 py-1 text-safe">v{APP_VERSION} → v{newer.version}</strong>
            {isSecurityRelease(newer.version) && <strong className="rounded-md bg-blush px-2 py-1 text-danger">安全紧急修复</strong>}
            <time className="hint" dateTime={newer.date}>{newer.date}</time>
          </div>
          {newer.notes && <div className="whitespace-pre-wrap text-body" dir="auto">
            {newer.notes.slice(0, 240)}
            {newer.notes.length > 240 && <details><summary>展开其余更新说明</summary>{newer.notes.slice(240)}</details>}
          </div>}
          {primary ? <Installer asset={primary} /> : <p className="hint">未找到匹配的安装包，请在发布页选择。</p>}
          {alternates.length > 0 && <details>
            <summary>其他安装包（{alternates.length}）</summary>
            {alternates.map((asset) => <Installer key={asset.name} asset={asset} />)}
          </details>}
          <div className="update-row">
            <button className={secondaryBtnCls} onClick={() =>
              void openExternalUrl(newer.url).catch(() => toast("无法打开发布页", "error"))}>打开发布页</button>
            {badge && <button className="quiet-action" onClick={() =>
              void setSetting("ignoredUpdateVersion", newer.version).catch(onSaveError)}>忽略此版本</button>}
          </div>
        </div>
      )}
    </div>
  );
}
