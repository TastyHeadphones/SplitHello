// The one-time certificate setup, in each system's own words.
import { openUrl, platform } from "nsh";
import { Bypass } from "bypass-native";

export type Setup = {
  steps: string[];
  action: string;
  run: () => void;
  /** Opens a page that only loads once the steps are done, where the app cannot tell by itself. */
  check?: () => void;
};

const browse = (url: string) => () => void openUrl(url).catch((error) => console.warn("cannot open", url, error));
const download = browse("http://splithello.internal/");
const check = browse("https://splithello.internal/");

export function setup(proxy: string | null | undefined): Setup {
  switch (platform.os) {
    case "macos":
      return {
        steps: ["Press the button below.", "macOS asks for your Mac password, in a window named “security”. Enter it and press Update Settings."],
        action: "Set up this Mac",
        run: () => Bypass.setUp(),
      };
    case "android":
      return {
        steps: [
          "Press the button below. It saves a file and opens your phone’s settings.",
          "Search the settings for “CA certificate” and open the first result.",
          "Android warns you about whoever owns the certificate. That is you, so tap “Install anyway”.",
          "Choose SplitHello.crt, then come back here.",
        ],
        action: "Save the file and open settings",
        run: () => Bypass.setUp(),
      };
    case "ios":
      return {
        steps: [
          "Press the button below, then tap Allow in Safari.",
          "In Settings, open General, then VPN & Device Management. Tap SplitHello, then Install.",
          "In Settings, open General, About, then Certificate Trust Settings. Turn on SplitHello.",
          "Come back here and press Check.",
        ],
        action: "Get the certificate",
        run: download,
        check,
      };
    default:
      return {
        steps: [
          `In your browser’s settings, set the HTTP and HTTPS proxy to ${proxy ?? "the address shown here"}.`,
          "In that browser, open http://splithello.internal/ to download the certificate.",
          "Add the file to the browser’s trusted authorities.",
          "Open https://splithello.internal/ to check it.",
        ],
        action: "Done",
        run: () => {},
      };
  }
}
