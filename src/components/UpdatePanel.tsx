import React, { useEffect, useState } from "react";
import { formatFileSize } from "../lib/fileTransfer";
import { openExternalUrl } from "../lib/platform";
import { useStore } from "../lib/store";
import {
  APP_VERSION,
  isInAppInstallSupported,
  isSecurityRelease,
  routeDisplayLabel,
  selectPlatformAssets,
  type Platform,
  type ReleaseAsset,
} from "../lib/updater";
import { normalizeUpdateDownloadMode, type UpdateDownloadMode } from "../lib/types";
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

function Installer({
  asset,
  platform,
  anyDownloadBusy,
  isPrimary = true,
}: {
  asset: ReleaseAsset;
  platform?: Platform;
  anyDownloadBusy: boolean;
  isPrimary?: boolean;
}) {
  const { updates, toast } = useStore();
  const [installing, setInstalling] = useState(false);
  const canInApp = isInAppInstallSupported(platform);
  const actionBtnCls = isPrimary ? primaryBtnCls : secondaryBtnCls;
  const dl = updates?.download;
  const isThisAsset = dl?.assetName === asset.name;
  const busy = isThisAsset && (dl?.status === "downloading" || dl?.status === "verifying");
  const otherBusy = anyDownloadBusy && !isThisAsset;
  const verifiedReady = isThisAsset && dl?.status === "verified" && dl?.result?.verified;
  const unverifiedDone = isThisAsset && dl?.status === "verified" && dl?.result && !dl.result.verified;
  const pct =
    dl && dl.total > 0
      ? Math.min(100, Math.max(0, Math.round((dl.downloaded / dl.total) * 100)))
      : 0;

  async function handleInstall() {
    if (!updates?.installDownloaded || installing) return;
    setInstalling(true);
    try {
      await updates.installDownloaded();
    } catch (e) {
      toast(e instanceof Error ? e.message : "无法启动安装程序", "error");
    } finally {
      setInstalling(false);
    }
  }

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
      ) : (
        <p className="hint text-clay">
          {canInApp ? "发布方未提供 SHA-256，已禁用第三方镜像并仅走 GitHub 直连。" : "发布方未提供 SHA-256"}
        </p>
      )}
      <p className="hint my-2">{installTip(asset.name)}</p>

      {busy && dl && (
        <div className="update-progress-box my-2 space-y-1.5" role="status" aria-live="polite">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="update-route-badge">{routeDisplayLabel(dl.route) || "正在连接"}</span>
            <span className="font-mono text-muted tabular-nums">
              {formatFileSize(dl.downloaded)} / {formatFileSize(dl.total)} · {pct}%
            </span>
          </div>
          <div
            className="attachment-progress"
            role="progressbar"
            aria-label={dl.status === "verifying" ? "正在校验安装包" : "正在下载安装包"}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={pct}
          >
            <div className="attachment-progress-bar" style={{ width: `${pct}%` }} />
          </div>
          {dl.note && <p className="hint">{dl.note}</p>}
        </div>
      )}

      {verifiedReady && (
        <div className="my-2 flex flex-wrap items-center gap-2" role="status">
          <span className="update-verified-badge">
            <Icon name="verified" size={14} />
            SHA-256 本地校验通过（未被篡改）
          </span>
          {dl?.route && <span className="update-route-badge">{routeDisplayLabel(dl.route)}</span>}
        </div>
      )}

      {unverifiedDone && dl?.note && (
        <p className="hint my-2 text-clay" role="status">{dl.note}</p>
      )}

      {isThisAsset && dl?.status === "cancelled" && dl.note && (
        <p className="hint my-2" role="status">{dl.note}</p>
      )}

      {isThisAsset && dl?.status === "error" && dl.error && (
        <p className="error my-2" role="alert">{dl.error}</p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        {canInApp ? (
          <>
            {verifiedReady ? (
              <button
                type="button"
                className={actionBtnCls}
                disabled={installing}
                onClick={() => void handleInstall()}
              >
                {installing ? <Spinner /> : <Icon name="download" size={15} />}
                {installing ? "正在启动安装…" : "立即安装"}
              </button>
            ) : busy ? (
              <button
                type="button"
                className={secondaryBtnCls}
                onClick={() => updates?.cancelDownload?.()}
              >
                <Icon name="x" size={15} />
                取消下载
              </button>
            ) : (
              <button
                type="button"
                className={actionBtnCls}
                disabled={otherBusy}
                onClick={() => void updates?.downloadAsset?.(asset)}
              >
                <Icon name="download" size={15} />
                下载并校验安装包
              </button>
            )}
            <button
              type="button"
              className={secondaryBtnCls}
              onClick={() => void openExternalUrl(asset.url).catch(() => toast("无法打开下载链接", "error"))}
            >
              浏览器下载
            </button>
          </>
        ) : (
          <button
            type="button"
            className={actionBtnCls}
            onClick={() => void openExternalUrl(asset.url).catch(() => toast("无法打开下载链接", "error"))}
          >
            下载安装包
          </button>
        )}
      </div>
    </div>
  );
}

export default function UpdatePanel() {
  const { updates, settings, setSetting, unlocked, toast } = useStore();
  const newer = updates?.newer;
  const platform = updates?.platform;
  const allAssets = newer && platform ? selectPlatformAssets(newer, platform) : [];
  const [primary, ...alternates] = allAssets;
  const [selectedAssetName, setSelectedAssetName] = useState<string>("");

  useEffect(() => {
    setSelectedAssetName(primary?.name ?? "");
  }, [newer?.tag, primary?.name]);

  if (!unlocked || !updates) return null;
  const { loading, release, error, waiting, badge } = updates;
  const dl = updates.download;
  const anyDownloadBusy = dl?.status === "downloading" || dl?.status === "verifying";
  const activeAsset =
    (anyDownloadBusy && dl?.assetName ? allAssets.find((a) => a.name === dl.assetName) : undefined) ??
    allAssets.find((a) => a.name === selectedAssetName) ??
    primary;
  const onSaveError = () => toast("更新设置保存失败，请重试", "error");
  const canInApp = isInAppInstallSupported(platform);
  const downloadMode: UpdateDownloadMode = normalizeUpdateDownloadMode(settings.updateDownloadMode);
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
      <div className="protection-card space-y-3">
        <Switch
          label="解锁后自动检查更新"
          description="仅解锁后向 GitHub Releases 查询最新版本号，不上传任何身份或聊天数据。"
          checked={settings.autoCheckUpdates}
          onChange={(next) => void setSetting("autoCheckUpdates", next).catch(onSaveError)}
        />
        {canInApp && (
          <div className="border-t border-line pt-3">
            <label className="flex flex-wrap items-center justify-between gap-2 text-[0.875rem] font-medium text-ink">
              <span>安装包下载线路</span>
              <select
                aria-label="安装包下载线路"
                className="input w-auto min-w-44 py-1.5 text-xs"
                value={downloadMode}
                onChange={(e) =>
                  void setSetting("updateDownloadMode", e.target.value as UpdateDownloadMode).catch(onSaveError)
                }
              >
                <option value="gh-proxy.com">gh-proxy.com 加速（默认）</option>
                <option value="ghproxy.net">ghproxy.net 加速</option>
                <option value="github">GitHub 官方直连</option>
              </select>
            </label>
            <p className="mt-1 text-[0.75rem] leading-5 text-muted">
              三条线路可自由切换，默认使用 gh-proxy.com；所选镜像超时、断流或校验未通过时自动回退备用镜像与 GitHub 直连。镜像仅在存在预期 SHA-256 时启用，本机校验通过前绝不执行或安装。
            </p>
          </div>
        )}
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
          {activeAsset ? (
            <Installer asset={activeAsset} platform={platform} anyDownloadBusy={anyDownloadBusy} isPrimary={!waiting} />
          ) : (
            <p className="hint">未找到匹配的安装包，请在发布页选择。</p>
          )}
          {alternates.length > 0 && primary && (
            <details>
              <summary>其他安装包（{alternates.length}）</summary>
              <div className="mt-2 space-y-1.5" role="radiogroup" aria-label="选择安装包">
                {allAssets.map((asset, idx) => {
                  const selected = activeAsset?.name === asset.name;
                  return (
                    <label
                      key={asset.name}
                      className={
                        "update-asset-option flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors " +
                        (selected
                          ? "border-clay bg-peach/50 text-ink"
                          : "border-line bg-surface text-body hover:bg-linen") +
                        (anyDownloadBusy ? " opacity-60 cursor-not-allowed" : " cursor-pointer")
                      }
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <input
                          type="radio"
                          name={`update-asset-${newer.tag}`}
                          checked={selected}
                          disabled={anyDownloadBusy}
                          onChange={() => setSelectedAssetName(asset.name)}
                        />
                        <span className="truncate font-medium text-ink">{asset.name}</span>
                        {idx === 0 && (
                          <span className="shrink-0 rounded-full bg-sage px-1.5 py-0.5 text-[0.6875rem] font-medium text-safe">
                            推荐
                          </span>
                        )}
                      </span>
                      <span className="shrink-0 whitespace-nowrap text-muted tabular-nums">
                        {formatFileSize(asset.size)}
                      </span>
                    </label>
                  );
                })}
              </div>
            </details>
          )}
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
