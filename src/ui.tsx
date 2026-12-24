// The app's styled controls: every color comes from the theme's tokens.
import { type JSX, Text, View, type ViewRef } from "nsh";
import { Button as BaseButton, Switch as BaseSwitch } from "nsh/base";

/** The one big switch. Its knob splits in two while it is on. */
export function BigSwitch(props: { label: string; checked: boolean; onChange: (on: boolean) => void }) {
  // Cut from whole circles: a corner's radius is held to half the width.
  const half = "h-[92px] w-[46px] overflow-hidden transition-transform duration-300";
  const circle = "absolute top-0 h-[92px] w-[92px] rounded-full bg-(--knob)";
  return (
    <BaseSwitch
      checked={props.checked}
      onChange={({ checked }) => props.onChange(checked)}
      accessibilityLabel={props.label}
      hitSlop={12}
      class="rounded-full focus-visible:ring-4 focus-visible:ring-foreground/40"
      trackClass="w-[208px] rounded-full bg-(--track) p-2 transition-colors duration-300 checked:bg-(--open-track)"
      thumbClass="h-[92px] w-[92px] transition-transform duration-300 checked:translate-x-[92px]"
      thumb={
        <View class="flex-row">
          <View class={`${half} ${props.checked ? "-translate-x-[8px]" : ""}`}>
            <View class={`${circle} left-0`} />
          </View>
          <View class={half}>
            <View class={`${circle} right-0`} />
          </View>
        </View>
      }
    />
  );
}

type Kind = "main" | "open" | "quiet";

const BUTTON: Record<Kind, [string, string]> = {
  main: ["bg-primary", "text-primary-foreground"],
  /** On the green screen. */
  open: ["bg-(--open-foreground)", "text-(--open)"],
  quiet: ["", "text-foreground"],
};

export function Button(props: { label: string; kind?: Kind; ref?: (view: ViewRef) => void; onPress: () => void }) {
  const look = () => BUTTON[props.kind ?? "main"];
  return (
    <BaseButton
      ref={props.ref}
      onPress={props.onPress}
      class={`min-h-[50px] items-center justify-center rounded-(--radius) px-6 py-3 transition-opacity active:opacity-70 focus-visible:ring-2 focus-visible:ring-foreground/50 ${look()[0]}`}
    >
      <Text class={`text-center text-lg font-semibold ${look()[1]}`}>{props.label}</Text>
    </BaseButton>
  );
}

export function TextButton(props: { label: string; light?: boolean; onPress: () => void }) {
  return (
    <BaseButton
      onPress={props.onPress}
      hitSlop={8}
      class="min-h-11 items-center justify-center rounded-(--radius) active:opacity-60 focus-visible:ring-2 focus-visible:ring-foreground/50"
    >
      <Text class={`text-base ${props.light ? "text-(--open-muted)" : "text-muted-foreground"}`}>{props.label}</Text>
    </BaseButton>
  );
}

/** A page over the main one, with its way back. */
export function Page(props: { title: string; onBack: () => void; children?: JSX.Element }) {
  return (
    <View class="w-full max-w-[560px] flex-1 self-center px-6 pb-6 pt-2">
      <View class="flex-row">
        <TextButton label="Back" onPress={props.onBack} />
      </View>
      <Text role="header" class="pb-4 text-3xl font-bold text-foreground">{props.title}</Text>
      {props.children}
    </View>
  );
}
