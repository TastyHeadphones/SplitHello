import { expect, open, test } from "nsh/test";
import { status } from "./src/status";

test("the switch turns on and off, and the log says so", async () => {
  const app = await open("./App.tsx");
  await app.waitFor("text:Off");
  await app.press("label:Open blocked sites");
  await app.waitFor("text:On");
  await app.press("text:Activity log");
  await app.waitFor("text:Export log");
  expect(app.texts().some((text) => text.includes("START proxy on 127.0.0.1:"))).toBe(true);
  await app.press("text:Back");
  await app.press("label:Open blocked sites");
  await app.waitFor("text:Off");
  await app.press("text:Activity log");
  await app.waitFor("text:Export log");
  expect(app.texts().some((text) => text.includes("STOP proxy"))).toBe(true);
});

test("what is left to do shows once it is on", async () => {
  const app = await open("./App.tsx");
  expect(app.texts().includes("Finish setup")).toBe(false);
  await app.press("label:Open blocked sites");
  await app.waitFor("text:Finish setup");
  await app.press("text:Finish setup");
  await app.waitFor("text:1");
  await app.press("text:Back");
  await app.press("label:Open blocked sites");
  await app.waitFor("text:Off");
});

// Headless runs have no data folder, so the export fails here; the Rust tests
// cover the file itself.
test("a failed export says so", async () => {
  const app = await open("./App.tsx");
  await app.press("text:Activity log");
  await app.press("text:Export log");
  await app.waitFor("text:Could not export the log.");
});

test("the status names each state", () => {
  const off = { state: "off", ready: false, problem: null, proxy: null } as const;
  expect(status(off)).toMatchObject({ look: "off", short: "Off", action: "Turn On", tooltip: "SplitHello: Off" });
  expect(status({ ...off, state: "starting" })).toMatchObject({ look: "busy", short: "Turning on…", action: "Turn Off" });
  expect(status({ ...off, state: "on" })).toMatchObject({ look: "on", short: "On", line: "On, but the setup is not finished" });
  expect(status({ ...off, state: "on", ready: true, proxy: "127.0.0.1:4321" })).toMatchObject({
    line: "On",
    tooltip: "SplitHello: On\nProxy: 127.0.0.1:4321",
    action: "Turn Off",
  });
  expect(status({ ...off, state: "stopping" })).toMatchObject({ look: "busy", action: "Turn On" });
  expect(status({ ...off, problem: "It broke." })).toMatchObject({ look: "problem", short: "Problem", line: "It broke." });
  // What went wrong earlier does not hide that it is on.
  expect(status({ ...off, state: "on", problem: "It broke." }).look).toBe("on");
});

for (const os of ["macos", "windows"] as const) {
  test(`on ${os} a closed window goes away and comes back while it is on`, async () => {
    const app = await open("./App.tsx", { platform: os });
    await app.press("label:Open blocked sites");
    await app.waitFor("text:On");
    await app.window("main").pressClose();
    await app.waitUntil(() => app.window("main").state()?.visible === false);
    await app.reopen();
    await app.waitUntil(() => app.window("main").state()?.visible === true);
    await app.waitFor("text:On");
    await app.press("label:Open blocked sites");
    await app.waitFor("text:Off");
  });
}
