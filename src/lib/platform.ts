// 剪贴板与文件导出：Tauri 环境用插件，浏览器环境优雅降级（便于开发预览）
function inTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function copyText(text: string): Promise<void> {
  if (inTauri()) {
    const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
    await writeText(text);
    return;
  }
  await navigator.clipboard.writeText(text);
}

export async function pasteText(): Promise<string | null> {
  if (inTauri()) {
    try {
      const { readText } = await import("@tauri-apps/plugin-clipboard-manager");
      return await readText();
    } catch {
      return null;
    }
  }
  try {
    return await navigator.clipboard.readText();
  } catch {
    return null;
  }
}

/** 弹出保存对话框并写入文本文件；校验非空写入并处理移动端安全作用域（用户取消返回 null） */
export async function saveTextFile(defaultName: string, contents: string): Promise<string | null> {
  if (!contents) {
    throw new Error("导出内容为空，已取消保存");
  }
  if (inTauri()) {
    const { save } = await import("@tauri-apps/plugin-dialog");
    const path = await save({ defaultPath: defaultName });
    if (!path) return null;
    const { tauri } = await import("./db");
    await tauri.writeTextFile(path, contents);
    return path;
  }
  // 浏览器 / PWA / 移动端 WebView：通过 Blob 下载（移动端支持时兼容 Web Share）
  const blob = new Blob([contents], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = defaultName;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  return defaultName;
}

/** 在系统默认浏览器中打开外部链接（Tauri 走 opener 插件，Web/PWA 走新标签页） */
export async function openExternalUrl(url: string): Promise<void> {
  const trimmed = url.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new Error("仅允许打开 http(s) 外部链接");
  }
  if (inTauri()) {
    const { openUrl } = await import("@tauri-apps/plugin-opener");
    await openUrl(trimmed);
    return;
  }
  // noopener 下即使成功打开也可能返回 null。保持当前页的房间配置和口令。
  const link = document.createElement("a");
  link.href = trimmed;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.click();
}
