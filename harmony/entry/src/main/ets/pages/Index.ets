// 密鸽 Pigeon 鸿蒙版：Web 组件壳，加载打包进 rawfile 的前端资源
// 加密与存储均在 Web 层完成（与桌面/移动版同一套前端代码），本壳不接触任何密钥。
import { webview } from "@kit.ArkWeb";

@Entry
@Component
struct Index {
  controller: webview.WebviewController = new webview.WebviewController();

  onBackPress(): boolean {
    try {
      if (this.controller.accessBackward()) {
        this.controller.backward();
        return true;
      }
    } catch {
      // WebView 尚未挂载时交由系统默认返回处理
    }
    return false;
  }

  build() {
    Column() {
      Web({
        src: "resource://rawfile/dist/index.html",
        controller: this.controller,
      })
        .width("100%")
        .height("100%")
        .javaScriptAccess(true)
        .domStorageAccess(true)
        .fileAccess(true)
        .darkMode(WebDarkMode.Off)
        .zoomAccess(false)
    }
    .width("100%")
    .height("100%")
    .backgroundColor("#f6f8fb")
  }
}
