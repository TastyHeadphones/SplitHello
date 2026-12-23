import { expect, open, test } from "nsh/test";

test("the switch starts and stops the proxy, and the log says so", async () => {
  const app = await open("./App.tsx");
  await app.waitFor("text:Off");
  await app.press("label:Bypass");
  await app.waitFor("text:On");
  expect(app.texts().some((text) => text.includes("START proxy on 127.0.0.1:"))).toBe(true);
  await app.press("label:Bypass");
  await app.waitFor("text:Off");
  expect(app.texts().some((text) => text.includes("STOP proxy"))).toBe(true);
});

// Headless runs have no data folder, so the export fails here; the Rust tests
// cover the file itself.
test("a failed export says so", async () => {
  const app = await open("./App.tsx");
  await app.press("text:Export log");
  await app.waitFor("text:Could not export the log.");
});
