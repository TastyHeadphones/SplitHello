import { expect, open, test } from "nsh/test";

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
