// What the menu bar (Mac) and the notification area (Windows, Linux) show.
import type { State } from "bypass-native";

export type Now = { state: State; ready: boolean; problem: string | null; proxy: string | null };
export type Look = "off" | "busy" | "on" | "problem";
export type Status = {
  look: Look;
  /** A word or two beside the Mac's icon. */
  short: string;
  /** The menu's first line. */
  line: string;
  /** What Windows shows when the pointer rests on the icon. */
  tooltip: string;
  /** The menu's switch. */
  action: string;
};

export const TITLE: Record<State, string> = {
  off: "Off",
  starting: "Turning on…",
  on: "On",
  stopping: "Turning off…",
};

export function status({ state, ready, problem, proxy }: Now): Status {
  const failed = state === "off" && problem !== null;
  const short = failed ? "Problem" : TITLE[state];
  const line = failed ? problem : state === "on" && !ready ? "On, but the setup is not finished" : short;
  return {
    look: failed ? "problem" : state === "on" || state === "off" ? state : "busy",
    short,
    line,
    tooltip: `SplitHello: ${line}${proxy ? `\nProxy: ${proxy}` : ""}`,
    action: state === "on" || state === "starting" ? "Turn Off" : "Turn On",
  };
}
