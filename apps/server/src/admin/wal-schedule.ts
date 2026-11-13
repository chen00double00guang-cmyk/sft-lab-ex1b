import { MaintenanceSchedule, type MaintenanceClock } from './maintenance-schedule.js';

export const WAL_CHECKPOINT_INTERVAL_MS = 60000;
export class WalSchedule extends MaintenanceSchedule {
  constructor(action: () => Promise<unknown>, onError?: (code: string) => void, time?: MaintenanceClock) {
    super(WAL_CHECKPOINT_INTERVAL_MS, action, onError, time, 'WAL_CHECKPOINT_FAILED');
  }
}
