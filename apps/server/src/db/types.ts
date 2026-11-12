export interface PasswordCredential {
  algorithm: 'scrypt-v1';
  salt: Uint8Array;
  hash: Uint8Array;
}

export interface PublicUser {
  userId: string;
  username: string;
  enabled: boolean;
  authVersion: number;
  aclVersion: number;
  quotaBytes: number;
  uploadBps: number;
  downloadBps: number;
}

export interface PasswordRecord extends PublicUser {
  credential: PasswordCredential;
}

export interface Principal {
  userId: string;
  username: string;
  authVersion: number;
  aclVersion: number;
  authMethod: 'password';
}

export interface DbCommands {
  health: { input: Record<string, never>; output: { schemaVersion: number; journalMode: string; synchronous: number; integrity: string; users: number; auditEvents: number } };
  'users.create': { input: { username: string; credential: PasswordCredential; quotaBytes?: number; uploadBps?: number; downloadBps?: number }; output: PublicUser };
  'users.get': { input: { userId: string }; output: PublicUser | null };
  'users.setPassword': { input: { userId: string; credential: PasswordCredential }; output: PublicUser };
  'users.setEnabled': { input: { userId: string; enabled: boolean }; output: PublicUser };
  'auth.lookupPassword': { input: { username: string }; output: PasswordRecord | null };
  'auth.confirmPassword': { input: { userId: string; expectedAuthVersion: number; attemptId: string; connectionId: string }; output: Principal | null };
  'auth.recordFailure': { input: { attemptId: string; connectionId: string }; output: null };
  close: { input: Record<string, never>; output: null };
}

export type DbCommand = keyof DbCommands;
export type DbRequest = { [K in DbCommand]: { id: number; command: K; input: DbCommands[K]['input'] } }[DbCommand];
export type DbResponse = { id: number; ok: true; result: unknown } | { id: number; ok: false; code: string };

export class DatabaseError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'DatabaseError'; }
}
