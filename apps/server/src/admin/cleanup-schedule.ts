import { MaintenanceSchedule, type MaintenanceClock } from './maintenance-schedule.js';

export const CLEANUP_INTERVAL_MS = 600000;
export type CleanupClock = MaintenanceClock;
export class CleanupSchedule extends MaintenanceSchedule {
  constructor(action: () => Promise<unknown>, onError?: (code: string) => void, time?: CleanupClock) {
    super(CLEANUP_INTERVAL_MS, action, onError, time, 'CLEANUP_FAILED');
  }
}
