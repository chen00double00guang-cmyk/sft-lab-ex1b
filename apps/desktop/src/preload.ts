import { contextBridge, ipcRenderer } from "electron";
import {controlRequest} from '../../../packages/protocol/src/file-control.js';
import { IPC, actionError, validCredentials, validKeyPassphrase, validDirectoryCommand, validDirectoryId, validDownloadInput, validDownloadCommand, validUploadInput, validUploadResumeInput, validTaskCommand, type ActionResult, type DesktopApi, type FileSelection, type KeySelectionResult, type ProfileResult, type RuntimeSnapshot, type SelectionResult, type SmokeBootstrap, type UploadResult } from "./shared.js";

const api: DesktopApi = {
  pendingDelete:(id)=>id===undefined||validDirectoryId(id)?ipcRenderer.invoke(IPC.pendingDelete,id??null):Promise.resolve([]),
  fileControl:r=>controlRequest(r)&&['permissions','delete','delete_status'].includes(r.action)?ipcRenderer.invoke(IPC.fileControl,r):Promise.resolve(actionError('INVALID_INPUT')),
  fileView:(id,version,token,page)=>validDirectoryId(id)&&validDirectoryId(token)&&typeof version==='string'&&Number.isSafeInteger(page)?ipcRenderer.invoke(IPC.fileView,id,version,token,page):Promise.resolve(actionError('INVALID_INPUT')),
  closeView:token=>validDirectoryId(token)?ipcRenderer.invoke(IPC.closeView,token):Promise.resolve(),
  getSnapshot: () => ipcRenderer.invoke(IPC.snapshot) as Promise<RuntimeSnapshot>,
  rendererReady: () => ipcRenderer.invoke(IPC.rendererReady) as Promise<void>,
  importProfile: () => ipcRenderer.invoke(IPC.importProfile) as Promise<ProfileResult>,
  connect: selectionId => ipcRenderer.invoke(IPC.connect, selectionId) as Promise<ActionResult>,
  loginPassword: (username, password) => validCredentials(username, password)
    ? ipcRenderer.invoke(IPC.loginPassword, username, password) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_INPUT")),
  selectKey: () => ipcRenderer.invoke(IPC.selectKey) as Promise<KeySelectionResult>,
  unlockKey(selectionId, passphrase) {
    if (!validDirectoryId(selectionId) || !validKeyPassphrase(passphrase)) return Promise.resolve(actionError("KEY_BAD_INPUT"));
    return ipcRenderer.invoke(IPC.unlockKey, selectionId, passphrase) as Promise<ActionResult>;
  },
  loginKey: () => ipcRenderer.invoke(IPC.loginKey) as Promise<ActionResult>,
  lockKey: () => ipcRenderer.invoke(IPC.lockKey) as Promise<ActionResult>,
  logout: () => ipcRenderer.invoke(IPC.logout) as Promise<ActionResult>,
  disconnect: () => ipcRenderer.invoke(IPC.disconnect) as Promise<ActionResult>,
  directory: command => validDirectoryCommand(command)
    ? ipcRenderer.invoke(IPC.directory, command) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_DIRECTORY")),
  startUpload: input => validUploadInput(input) ? ipcRenderer.invoke(IPC.startUpload, input) as Promise<UploadResult>
    : Promise.resolve(actionError("INVALID_UPLOAD")),
  taskCommand: command => validTaskCommand(command) ? ipcRenderer.invoke(IPC.taskCommand, command) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_INPUT")),
  selectUploadResume: operationId => validDirectoryId(operationId) ? ipcRenderer.invoke(IPC.selectUploadResume, operationId) as Promise<SelectionResult>
    : Promise.resolve({ status: "error", code: "UNAVAILABLE", message: "请选择可恢复的上传任务。" }),
  resumeUpload: input => validUploadResumeInput(input) ? ipcRenderer.invoke(IPC.resumeUpload, input) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_UPLOAD")),
  startDownload: input => validDownloadInput(input) ? ipcRenderer.invoke(IPC.startDownload, input) as Promise<UploadResult>
    : Promise.resolve(actionError("INVALID_DOWNLOAD")),
  downloadCommand: command => validDownloadCommand(command) ? ipcRenderer.invoke(IPC.downloadCommand, command) as Promise<ActionResult>
    : Promise.resolve(actionError("INVALID_INPUT")),
  selectSource: () => ipcRenderer.invoke(IPC.selectSource) as Promise<SelectionResult>,
  selectDestination: fileId => validDirectoryId(fileId) ? ipcRenderer.invoke(IPC.selectDestination, fileId) as Promise<SelectionResult>
    : Promise.resolve({ status: "error", code: "UNAVAILABLE", message: "请选择当前可读取的文件。" }),
  selectDownloadRetry: operationId => validDirectoryId(operationId) ? ipcRenderer.invoke(IPC.selectDownloadRetry, operationId) as Promise<SelectionResult>
    : Promise.resolve({ status: "error", code: "UNAVAILABLE", message: "请选择可从头重试的下载任务。" }),
  releaseSelection: selectionId => ipcRenderer.invoke(IPC.releaseSelection, selectionId) as Promise<boolean>,
  onStatusChanged(listener) {
    const receive = (_event: Electron.IpcRendererEvent, snapshot: RuntimeSnapshot): void => { listener(snapshot); };
    ipcRenderer.on(IPC.statusChanged, receive);
    return () => ipcRenderer.removeListener(IPC.statusChanged, receive);
  },
};
if (process.argv.includes("--sft-g1-smoke") || process.argv.includes("--sft-g2-directory-smoke") || process.argv.includes("--sft-g2-upload-smoke") || process.argv.includes("--sft-g2-download-smoke")) {
  api.smoke = Object.freeze({
    bootstrap: () => ipcRenderer.invoke(IPC.smokeBootstrap) as Promise<SmokeBootstrap>,
    step: (stage: "authenticated" | "finished" | "failed") => ipcRenderer.invoke(IPC.smokeStep, stage) as Promise<void>,
    ...(process.argv.includes("--sft-g2-upload-smoke") ? { prepareUploadSource: () => ipcRenderer.invoke(IPC.smokeSource) as Promise<FileSelection> } : {}),
    ...(process.argv.includes("--sft-g2-download-smoke") ? { prepareDownloadDestination: () => ipcRenderer.invoke(IPC.smokeDestination) as Promise<{ selection: FileSelection; fileId: string }> } : {}),
  });
}
contextBridge.exposeInMainWorld("sftDesktop", Object.freeze(api));
