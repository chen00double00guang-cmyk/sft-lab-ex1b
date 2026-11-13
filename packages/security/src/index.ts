export { PasswordError, PasswordService, SCRYPT_PARAMETERS, createDummyCredential, validateCredential } from './password.js';
export type { PasswordCredential } from './password.js';
export { AuthRateLimiter } from './limiter.js';
export type { LimitDecision } from './limiter.js';
export { TlsConfigurationError, connectVerifiedTls, createClientTrust, createServerTlsOptions,
  loadClientTrust, loadServerIdentity } from './tls.js';
export type { ClientTrust, ServerIdentity, VerifiedTlsConnectionOptions } from './tls.js';
export { KeyAuthError, KEY_AUTH_EXPORTER_LABEL, KEY_AUTH_CHALLENGE_MS, keyAuthBytes, readEd25519PublicKey, verifyKeyProof } from './key-auth.js';
export type { KeyChallenge } from './key-auth.js';
export { KeyMaterialError, parseKeyEnrollment, readKeyEnrollment, readEncryptedPrivateKey, validateEncryptedPkcs8 } from './key-material.js';
export type { KeyMaterialCode, KeyEnrollment, KeyFileSelection } from './key-material.js';
export { KeySigner } from './key-signer.js';
export type { KeySignerOptions, SigningCredential } from './key-signer.js';
