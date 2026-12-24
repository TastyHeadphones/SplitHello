// The status outside the window: in the menu bar at the top of a Mac's screen,
// by the clock on Windows and in the panel on Linux.
import { platform } from "nsh";
import { Application, Tray } from "nsh/desktop";
import menuOff from "../icons/status/off.svg";
import menuOn from "../icons/status/on.svg";
import busy from "../icons/status/busy.png";
import off from "../icons/status/off.png";
import on from "../icons/status/on.png";
import problem from "../icons/status/problem.png";
import { type Now, status } from "./status";

const ICON = { off, busy, on, problem };

export type Actions = { setOn: (on: boolean) => void; show: () => void; finishSetup: () => void };

export function showStatus(now: Now, { setOn, show, finishSetup }: Actions) {
  const { look, short, line, tooltip, action } = status(now);
  const mac = platform.os === "macos";
  Tray.set({
    // A Mac draws the shape in the menu bar's own color, with the word beside it.
    icon: mac ? (look === "on" ? menuOn : menuOff) : ICON[look],
    title: mac ? [{ text: ` ${short}` }] : [],
    tooltip,
    // A Mac's menu opens on any click, as its other menu bar items do.
    onClick: mac ? undefined : show,
    menu: [
      { label: line, disabled: true },
      { type: "separator" },
      { label: action, disabled: now.state === "stopping", onSelect: () => setOn(action === "Turn On") },
      now.state === "on" && !now.ready && { label: "Finish Setup…", onSelect: finishSetup },
      { label: "Open SplitHello", onSelect: show },
      { type: "separator" },
      { label: "Quit SplitHello", onSelect: () => Application.quit() },
    ],
  });
}
