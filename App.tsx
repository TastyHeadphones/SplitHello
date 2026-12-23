import { cleanup, List, mount, signal, Text, View, type ViewRef } from "nsh";
import { Window } from "nsh/desktop";
import { Share } from "nsh-extra";
import { Bypass, type Line, type State } from "bypass-native";
import { Button, Switch } from "./src/ui";

const STATUS: Record<State, string> = {
  off: "Off",
  starting: "Starting…",
  on: "On",
  stopping: "Stopping…",
};

const state = signal<State>("off");
const lines = signal<Line[]>([]);
const problem = signal("");
let revision = "";

function refresh() {
  const now = Bypass.snapshot(revision);
  revision = now.revision;
  state.set(now.state);
  if (now.lines) lines.set(now.lines);
}

function setOn(on: boolean) {
  Bypass.setOn(on);
  refresh();
}

async function exportLog(anchor?: ViewRef) {
  try {
    problem.set("");
    await Share.show({ title: "SplitHello log", files: [Bypass.exportLog()], anchor });
  } catch (error) {
    console.warn("export failed", error);
    problem.set("Could not export the log.");
  }
}

refresh();

function App() {
  let button: ViewRef | undefined;
  const timer = setInterval(refresh, 1000);
  cleanup(() => clearInterval(timer));
  return (
    <View class="flex-1 bg-background pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)]">
      <View class="flex-1 gap-4 p-4">
        <View class="flex-row items-center justify-between">
          <Text class="text-2xl font-semibold text-foreground">{STATUS[state()]}</Text>
          <Switch label="Bypass" checked={state() === "on" || state() === "starting"} onChange={setOn} />
        </View>
        <View class="flex-1 overflow-hidden rounded-(--radius) border border-border bg-card">
          <If
            when={lines().length > 0}
            else={<Text class="p-4 text-base text-muted-foreground">Nothing logged yet. Turn the switch on.</Text>}
          >
            <List each={lines()} keyExtractor={(line) => String(line.id)} estimatedItemSize={36} class="flex-1" contentClass="py-2">
              {(line) => (
                <Text class="px-3 py-1 font-mono text-xs text-card-foreground">
                  {line().text}
                </Text>
              )}
            </List>
          </If>
        </View>
        <If when={problem()}>
          <Text class="text-sm text-destructive">{problem()}</Text>
        </If>
        <Button label="Export log" ref={(view) => (button = view)} onPress={() => exportLog(button)} />
      </View>
    </View>
  );
}

mount(() => <Window id="main">{App}</Window>);
