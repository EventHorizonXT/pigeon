import { AbilityConstant, UIAbility, Want } from "@kit.AbilityKit";
import { hilog } from "@kit.PerformanceAnalysisKit";
import { window } from "@kit.ArkUI";

const DOMAIN = 0x0000;

export default class EntryAbility extends UIAbility {
  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(DOMAIN, "pigeon", "%{public}s", "Ability onCreate");
  }

  onDestroy(): void {
    hilog.info(DOMAIN, "pigeon", "%{public}s", "Ability onDestroy");
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    hilog.info(DOMAIN, "pigeon", "%{public}s", "Ability onWindowStageCreate");
    windowStage.loadContent("pages/Index", (err) => {
      if (err.code) {
        hilog.error(DOMAIN, "pigeon", "loadContent failed: %{public}s", JSON.stringify(err));
        return;
      }
      hilog.info(DOMAIN, "pigeon", "%{public}s", "loadContent ok");
    });
  }

  onWindowStageDestroy(): void {
    hilog.info(DOMAIN, "pigeon", "%{public}s", "Ability onWindowStageDestroy");
  }

  onForeground(): void {
    hilog.info(DOMAIN, "pigeon", "%{public}s", "Ability onForeground");
  }

  onBackground(): void {
    hilog.info(DOMAIN, "pigeon", "%{public}s", "Ability onBackground");
  }
}
