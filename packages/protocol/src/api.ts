/**
 * Owner: A (everyone reviews). Keep in sync with docs/protocol.md §1.
 * REST request/response shapes. Binary values are base64 strings on the wire.
 * The sender is ALWAYS taken from the session cookie on the server, never from these bodies.
 */

export type ApiErrorCode =
  | "validation_error"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "rate_limited"
  | "internal_error";

export interface ApiErrorResponse {
  error: ApiError;
}

export interface ApiError {
  code: ApiErrorCode;
  message: string;
}

export interface RegisterRequest {
  username: string;
  password: string;
}

export interface RegisterResponse {
  user: AuthenticatedUser;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  user: AuthenticatedUser;
}

export interface LogoutResponse {
  ok: true;
}

export interface AuthenticatedUser {
  username: string;
}

export interface MeResponse {
  user: AuthenticatedUser;
}

export interface UserSummary {
  username: string;
  online: boolean;
}

export interface UserListResponse {
  users: UserSummary[];
}

export interface PublishIdentityKeyRequest {
  identityPublicKey: string; // base64, Ed25519
}

export interface PublishIdentityKeyResponse {
  ok: true;
}

export interface IdentityKeyResponse {
  username: string;
  identityPublicKey: string; // base64 – NOT trusted until the user verifies the fingerprint
}

export interface CreateConversationRequest {
  username: string;
}

export interface ConversationResponse {
  conversationId: string;
  participants: [string, string];
}

/** Wire representation of the authenticated ratchet header. */
export interface EncryptedMessageHeader {
  version: string;
  conversationId: string;
  sessionId: string;
  senderId: string;
  receiverId: string;
  ratchetPublicKey: string;
  previousChainLength: number;
  messageNumber: number;
}

export interface EncryptedMessageRecord {
  id: number;
  conversationId: string;
  sender: string;
  header: EncryptedMessageHeader;
  ciphertext: string;
  createdAt: number;
}

export interface ConversationMessagesResponse {
  conversationId: string;
  messages: EncryptedMessageRecord[];
}
