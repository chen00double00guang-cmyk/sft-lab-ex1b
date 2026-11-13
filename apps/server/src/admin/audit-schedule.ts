import { MaintenanceSchedule, type MaintenanceClock } from './maintenance-schedule.js';

export const AUDIT_COLLECT_INTERVAL_MS = 60000;
export class AuditSchedule extends MaintenanceSchedule {
  constructor(action: () => Promise<unknown>, onError?: (code: string) => void, time?: MaintenanceClock) {
    super(AUDIT_COLLECT_INTERVAL_MS, action, onError, time, 'AUDIT_COLLECT_FAILED');
  }
}
