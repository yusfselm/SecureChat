/**
 * Owner: A (everyone reviews). Keep in sync with docs/protocol.md §1.
 * REST request/response shapes. Binary values are base64 strings on the wire.
 * The sender is ALWAYS taken from the session cookie on the server, never from these bodies.
 */

/** TODO: agree on the final error codes and whether validation details are needed. */
export type ApiErrorCode =
  | "validation_error"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "rate_limited"
  | "internal_error";

export interface ApiErrorResponse {
  error: {
    code: ApiErrorCode;
    message: string;
  };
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

/** TODO: agree with Track C on the REST representation for encrypted message records. */
