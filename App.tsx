import { cleanup, effect, List, mount, platform, Scroll, signal, Text, View, type ViewRef } from "nsh";
import { Application, type CloseReason, isAvailable as isDesktop, Window, type WindowRef } from "nsh/desktop";
import { BackHandler } from "nsh/mobile";
import { Share } from "nsh-extra";
import { Bypass, type Line, type State } from "bypass-native";
import { setup } from "./src/setup";
import { TITLE } from "./src/status";
import { showStatus } from "./src/tray";
import { BigSwitch, Button, Page, TextButton } from "./src/ui";

const state = signal<State>("off");
const ready = signal(false);
const proxy = signal<string | null>(null);
const problem = signal<string | null>(null);
const lines = signal<Line[]>([]);
const page = signal<"home" | "setup" | "log">("home");
const exportProblem = signal("");
let revision = "";

function refresh() {
  const now = Bypass.snapshot(revision);
  revision = now.revision;
  state.set(now.state);
  ready.set(now.ready);
  proxy.set(now.proxy ?? null);
  problem.set(now.problem ?? null);
  if (now.lines) lines.set(now.lines);
}

function setOn(on: boolean) {
  Bypass.setOn(on);
  refresh();
}

async function exportLog(anchor?: ViewRef) {
  try {
    exportProblem.set("");
    await Share.show({ title: "SplitHello log", files: [Bypass.exportLog()], anchor });
  } catch (error) {
    console.warn("export failed", error);
    exportProblem.set("Could not export the log.");
  }
}

const isOpen = () => state() === "on";

/** Where it goes on once its window is closed. */
const STAYS: Record<string, string> = {
  macos: " You can close this window: SplitHello stays in the menu bar at the top of the screen.",
  windows: " You can close this window: SplitHello stays by the clock, at the bottom right.",
};

function hint(): string {
  switch (state()) {
    case "off":
      return "Turn the switch on to open blocked sites.";
    case "starting":
      return platform.os === "android" ? "If Android asks about a VPN, tap OK." : "This takes a moment.";
    case "stopping":
      return "This takes a moment.";
    case "on":
      if (!ready()) return "One step left. Most blocked sites open only after a short setup, which you do once.";
      return `Open any site in your browser.${STAYS[platform.os] ?? ""}`;
  }
}

function Home() {
  return (
    <View class="w-full max-w-[480px] flex-1 self-center px-6 pb-4">
      <View class="flex-1 items-center justify-center gap-10">
        <BigSwitch label="Open blocked sites" checked={isOpen() || state() === "starting"} onChange={setOn} />
        <View class="items-center gap-3">
          <Text
            role="header"
            class={`text-center text-4xl font-bold ${isOpen() ? "text-(--open-foreground)" : "text-foreground"}`}
          >
            {TITLE[state()]}
          </Text>
          <Text
            class={`max-w-[330px] text-center text-lg ${isOpen() ? "text-(--open-muted)" : "text-muted-foreground"}`}
          >
            {hint()}
          </Text>
          <If when={problem()}>
            <Text class={`max-w-[330px] text-center text-base ${isOpen() ? "text-(--open-foreground)" : "text-destructive"}`}>
              {problem()}
            </Text>
          </If>
        </View>
        <If when={isOpen() && !ready()}>
          <Button label="Finish setup" kind="open" onPress={() => page.set("setup")} />
        </If>
      </View>
      <TextButton label="Activity log" light={isOpen()} onPress={() => page.set("log")} />
    </View>
  );
}

function SetupPage() {
  const now = () => setup(proxy());
  return (
    <Page title={ready() ? "Setup is done" : "Finish setup"} onBack={() => page.set("home")}>
      <If
        when={!ready()}
        else={
          <View class="gap-6">
            <Text class="text-lg text-muted-foreground">You will not have to do this again. Open any site in your browser.</Text>
            <Button label="OK" onPress={() => page.set("home")} />
          </View>
        }
      >
        <Scroll class="flex-1">
          <View class="gap-6 pb-6">
          <Text class="text-base text-muted-foreground">
            SplitHello needs a certificate that your device trusts. It is made on this device, and its key never leaves it.
          </Text>
          <View class="gap-5">
            <Each of={now().steps}>
              {(step, at) => (
                <View class="flex-row gap-4">
                  <Text class="w-6 text-2xl font-bold text-foreground">{String(at() + 1)}</Text>
                  <Text class="flex-1 pt-0.5 text-lg text-foreground">{step()}</Text>
                </View>
              )}
            </Each>
          </View>
          <If when={problem()}>
            <Text class="text-base text-destructive">{problem()}</Text>
          </If>
        </View>
        </Scroll>
        <View class="gap-2">
          <Button
            label={now().action}
            onPress={() => {
              if (now().action === "Done") page.set("home");
              else now().run();
            }}
          />
          <If when={now().check}>
            <Button label="Check" kind="quiet" onPress={() => now().check?.()} />
          </If>
        </View>
      </If>
    </Page>
  );
}

function LogPage() {
  let button: ViewRef | undefined;
  return (
    <Page title="Activity log" onBack={() => page.set("home")}>
      <View class="mb-4 flex-1 overflow-hidden rounded-(--radius) border border-border bg-card">
        <If
          when={lines().length > 0}
          else={<Text class="p-4 text-base text-muted-foreground">Nothing yet. Turn the switch on first.</Text>}
        >
          <List each={lines()} keyExtractor={(line) => String(line.id)} estimatedItemSize={36} class="flex-1" contentClass="py-2">
            {(line) => <Text class="px-4 py-1 font-mono text-xs text-card-foreground">{line().text}</Text>}
          </List>
        </If>
      </View>
      <If when={exportProblem()}>
        <Text class="pb-3 text-sm text-destructive">{exportProblem()}</Text>
      </If>
      <Button label="Export log" ref={(view) => (button = view)} onPress={() => exportLog(button)} />
    </Page>
  );
}

refresh();

function App() {
  BackHandler.on("press", () => {
    if (page() === "home") return false;
    page.set("home");
    return true;
  });
  return (
    <View
      class={`flex-1 pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)] transition-colors duration-300 ${page() === "home" && isOpen() ? "bg-(--open)" : "bg-background"}`}
    >
      <If when={page() === "home"}>
        <Home />
      </If>
      <If when={page() === "setup"}>
        <SetupPage />
      </If>
      <If when={page() === "log"}>
        <LogPage />
      </If>
    </View>
  );
}

let main: WindowRef | undefined;

/** A Mac's apps outlive their window. On Windows only one that is on does, by
 * the clock. A Linux desktop may have no place for the icon to call it back. */
function close(reason: CloseReason) {
  const stays = platform.os === "macos" || (platform.os === "windows" && state() !== "off");
  if (stays && reason !== "system") main?.hide();
  else Application.quit();
}

mount(() => {
  const timer = setInterval(refresh, 1000);
  cleanup(() => clearInterval(timer));
  if (isDesktop) {
    const show = () => main?.focus();
    Application.on("reopen", show);
    effect(() =>
      showStatus(
        { state: state(), ready: ready(), problem: problem(), proxy: proxy() },
        {
          setOn,
          show,
          finishSetup: () => {
            page.set("setup");
            show();
          },
        },
      ),
    );
  }
  return (
    <Window
      id="main"
      ref={(window) => (main = window)}
      closeOnPress={false}
      onClosePress={({ reason }) => close(reason)}
      defaultSize={{ width: 440, height: 640 }}
      minSize={{ width: 340, height: 520 }}
    >
      {App}
    </Window>
  );
});
