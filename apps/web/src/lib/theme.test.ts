import { afterEach, expect, it, vi } from "vitest";
import { applyTheme, readTheme, resolveTheme, setTheme } from "./theme";

afterEach(() => { vi.restoreAllMocks(); try { localStorage.clear(); } catch { /* */ } document.documentElement.classList.remove("dark"); });

it("defaults to system and ignores unknown stored values", () => {
  expect(readTheme()).toBe("system");
  localStorage.setItem("leasegate.theme", "<x>");
  expect(readTheme()).toBe("system");
});
it("persists and applies an explicit choice", () => {
  setTheme("dark");
  expect(readTheme()).toBe("dark");
  expect(document.documentElement.classList.contains("dark")).toBe(true);
  setTheme("light");
  expect(document.documentElement.classList.contains("dark")).toBe(false);
});
it("system follows the OS preference", () => {
  expect(resolveTheme("system", true)).toBe("dark");
  expect(resolveTheme("system", false)).toBe("light");
  expect(resolveTheme("light", true)).toBe("light");
});
it("survives blocked storage", () => {
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("blocked"); });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("blocked"); });
  expect(readTheme()).toBe("system");
  expect(() => setTheme("dark")).not.toThrow();
  expect(document.documentElement.classList.contains("dark")).toBe(true);
  applyTheme("light");
  expect(document.documentElement.classList.contains("dark")).toBe(false);
});
