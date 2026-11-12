import { contextBridge, ipcRenderer } from "electron";
import { IPC, actionError, validCredentials, validDirectoryCommand, validUploadInput, validTaskCommand, type ActionResult, type DesktopApi, type FileSelection, type ProfileResult, type RuntimeSnapshot, type SelectionResult, type SmokeBootstrap, type UploadResult } from "./shared.js";

const api: DesktopApi = {
  getSnapshot: () => ipcRenderer.invoke(IPC.snapshot) as Promise<RuntimeSnapshot>,
  rendererReady: () => ipcRenderer.invoke(IPC.rendererReady) as Promise<void>,
  importProfile: () => ipcRenderer.invoke(IPC.importProfile) as Promise<ProfileResult>,
  connect: selectionId => ipcRenderer.invoke(IPC.connect, selectionId) as Promise<ActionResult>,
  loginPassword: (username, password) => validCredentials(username, password)
    ? ipcRenderer.invoke(IPC.loginPassword, username, password) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_INPUT")),
  logout: () => ipcRenderer.invoke(IPC.logout) as Promise<ActionResult>,
  disconnect: () => ipcRenderer.invoke(IPC.disconnect) as Promise<ActionResult>,
  directory: command => validDirectoryCommand(command)
    ? ipcRenderer.invoke(IPC.directory, command) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_DIRECTORY")),
  startUpload: input => validUploadInput(input) ? ipcRenderer.invoke(IPC.startUpload, input) as Promise<UploadResult>
    : Promise.resolve(actionError("INVALID_UPLOAD")),
  taskCommand: command => validTaskCommand(command) ? ipcRenderer.invoke(IPC.taskCommand, command) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_INPUT")),
  selectSource: () => ipcRenderer.invoke(IPC.selectSource) as Promise<SelectionResult>,
  selectDestination: () => ipcRenderer.invoke(IPC.selectDestination) as Promise<SelectionResult>,
  releaseSelection: selectionId => ipcRenderer.invoke(IPC.releaseSelection, selectionId) as Promise<boolean>,
  onStatusChanged(listener) {
    const receive = (_event: Electron.IpcRendererEvent, snapshot: RuntimeSnapshot): void => { listener(snapshot); };
    ipcRenderer.on(IPC.statusChanged, receive);
    return () => ipcRenderer.removeListener(IPC.statusChanged, receive);
  },
};
if (process.argv.includes("--sft-g1-smoke") || process.argv.includes("--sft-g2-directory-smoke") || process.argv.includes("--sft-g2-upload-smoke")) {
  api.smoke = Object.freeze({
    bootstrap: () => ipcRenderer.invoke(IPC.smokeBootstrap) as Promise<SmokeBootstrap>,
    step: (stage: "authenticated" | "finished" | "failed") => ipcRenderer.invoke(IPC.smokeStep, stage) as Promise<void>,
    ...(process.argv.includes("--sft-g2-upload-smoke") ? { prepareUploadSource: () => ipcRenderer.invoke(IPC.smokeSource) as Promise<FileSelection> } : {}),
  });
}
contextBridge.exposeInMainWorld("sftDesktop", Object.freeze(api));
