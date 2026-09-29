import { abilityAccessCtrl, AbilityConstant, Permissions, UIAbility, Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { window } from '@kit.ArkUI';

const DOMAIN = 0x0000;

export default class EntryAbility extends UIAbility {
  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(DOMAIN, 'TwoFa', '%{public}s', 'Ability onCreate');
  }

  onDestroy(): void {
    hilog.info(DOMAIN, 'TwoFa', '%{public}s', 'Ability onDestroy');
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    hilog.info(DOMAIN, 'TwoFa', '%{public}s', 'Ability onWindowStageCreate');
    const permissions: Permissions[] = [
      'ohos.permission.PRIVACY_WINDOW',
    ];
    abilityAccessCtrl.createAtManager().requestPermissionsFromUser(this.context, permissions).then(() => {
      windowStage.getMainWindowSync().setWindowPrivacyMode(true).catch((error: Error) => {
        hilog.error(DOMAIN, 'TwoFa', 'Failed to enable privacy mode. Cause: %{public}s', error.message);
      });
    }).catch((error: Error) => {
      hilog.error(DOMAIN, 'TwoFa', 'Failed to request privacy permissions. Cause: %{public}s', error.message);
    });
    windowStage.loadContent('pages/Index', (err) => {
      if (err.code) {
        hilog.error(DOMAIN, 'TwoFa', 'Failed to load Index. Cause: %{public}s', JSON.stringify(err));
      }
    });
  }

  onWindowStageDestroy(): void {
    hilog.info(DOMAIN, 'TwoFa', '%{public}s', 'Ability onWindowStageDestroy');
  }

  onForeground(): void {
    AppStorage.setOrCreate('twofaForeground', true);
    hilog.info(DOMAIN, 'TwoFa', '%{public}s', 'Ability onForeground');
  }

  onBackground(): void {
    AppStorage.setOrCreate('twofaForeground', false);
    hilog.info(DOMAIN, 'TwoFa', '%{public}s', 'Ability onBackground');
  }
}
