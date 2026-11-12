import type { DesktopApi } from "../src/shared.js";

declare global {
  interface Window {
    sftDesktop?: DesktopApi;
  }
}

export {};
