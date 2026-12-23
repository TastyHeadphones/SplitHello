// The app's styled controls: every color comes from the theme's tokens.
import { Text, type ViewRef } from "nsh";
import { Button as BaseButton, Switch as BaseSwitch } from "nsh/base";

export function Switch(props: { label: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <BaseSwitch
      checked={props.checked}
      onChange={({ checked }) => props.onChange(checked)}
      accessibilityLabel={props.label}
      hitSlop={10}
      trackClass="w-[51px] rounded-full bg-input p-0.5 transition-colors duration-200 checked:bg-primary"
      thumbClass="size-[27px] rounded-full bg-background shadow-sm transition-transform duration-200 checked:translate-x-5"
    />
  );
}

export function Button(props: { label: string; ref?: (view: ViewRef) => void; onPress: () => void }) {
  return (
    <BaseButton
      ref={props.ref}
      onPress={props.onPress}
      class="h-11 items-center justify-center rounded-(--radius) bg-secondary px-4 transition-opacity active:opacity-70"
    >
      <Text class="text-base font-medium text-secondary-foreground">{props.label}</Text>
    </BaseButton>
  );
}
