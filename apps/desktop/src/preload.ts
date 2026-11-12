import { contextBridge, ipcRenderer } from "electron";
import { IPC, type DesktopApi, type RuntimeSnapshot, type SelectionResult } from "./shared.js";

const api: DesktopApi = {
  getSnapshot: () => ipcRenderer.invoke(IPC.snapshot) as Promise<RuntimeSnapshot>,
  rendererReady: () => ipcRenderer.invoke(IPC.rendererReady) as Promise<void>,
  selectSource: () => ipcRenderer.invoke(IPC.selectSource) as Promise<SelectionResult>,
  selectDestination: () => ipcRenderer.invoke(IPC.selectDestination) as Promise<SelectionResult>,
  releaseSelection: (selectionId) =>
    ipcRenderer.invoke(IPC.releaseSelection, selectionId) as Promise<boolean>,
  onStatusChanged(listener) {
    const receive = (_event: Electron.IpcRendererEvent, snapshot: RuntimeSnapshot): void => {
      listener(snapshot);
    };
    ipcRenderer.on(IPC.statusChanged, receive);
    return () => ipcRenderer.removeListener(IPC.statusChanged, receive);
  },
};

contextBridge.exposeInMainWorld("sftDesktop", Object.freeze(api));
