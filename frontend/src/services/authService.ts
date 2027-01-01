// Defines the authentication service for handling user registration, login, logout, and fetching the current user. 
// It utilizes the apiClient for making HTTP requests and manages authentication state using setAuthentication and clearAuthentication functions.
import { apiClient, setAuthentication, clearAuthentication } from './api';

import {
  userSchema,
  loginResponseSchema,
} from '../types/authSchemas';

import type {
  LoginRequest,
  RegisterRequest,
} from '../types/auth';

/** Supported OAuth providers for social sign-in and explicit account linking. */
export type SocialProvider = 'google' | 'microsoft';

/**
 * Resolves the backend API base URL for top-level OAuth redirects.
 *
 * @returns Normalized backend base URL without trailing slashes.
 */
function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL;

  if (typeof configured === 'string' && configured.trim()) {
    return configured.trim().replace(/\/+$/, '');
  }

  return 'http://localhost:8000';
}

/**
 * Initiates explicit social account linking for an already-authenticated user.
 *
 * Uses a full-page browser navigation rather than {@link apiClient} so the
 * browser sends and receives the state-bound `oauth_browser_{state}` cookie and
 * follows the backend `302`/`303` OAuth redirect flow.
 *
 * @param provider - Target social provider (`'google'` or `'microsoft'`).
 */
export function startSocialLink(provider: SocialProvider): void {
  window.location.assign(`${getApiBaseUrl()}/auth/social/link/${provider}`);
}

/**
 * Authentication service for registering users, signing in, signing out,
 * retrieving or refreshing the current user profile, and initiating explicit
 * social account linking after resolving an email conflict.
 *
 * Uses {@link apiClient} for HTTP requests and updates local authentication state
 * via {@link setAuthentication} and {@link clearAuthentication}.
 */
export const authService = {
  /**
   * Registers a new user account and validates the returned user payload.
   *
   * @param data - Registration form payload containing user credentials and details.
   * @returns The parsed user record matching {@link userSchema}.
   * @throws {ZodError} If the API response does not match {@link userSchema}.
   */
  async register(data: RegisterRequest) {
    const response = await apiClient<unknown>(
      '/auth/register',
      {
        method: 'POST',
        data,
      }
    );

    return userSchema.parse(response);
  },

  /**
   * Authenticates a user with email/password credentials, persists the session
   * token and user profile in client auth state, and returns the parsed response.
   *
   * @param data - Login credentials containing email and password.
   * @returns The parsed login response matching {@link loginResponseSchema}.
   * @throws {ZodError} If the API response does not match {@link loginResponseSchema}.
   */
  async login(data: LoginRequest) {
    const response = await apiClient<unknown>(
      '/auth/login',
      {
        method: 'POST',
        data,
      }
    );

    const result = loginResponseSchema.parse(response);

    setAuthentication(result.access_token, result.user);

    return result;
  },

  /**
   * Signs out the current user on the backend and clears local client
   * authentication state even if the network request fails.
   *
   * @returns Resolves once local authentication state is cleared.
   */
  async logout(): Promise<void> {
    try {
      await apiClient('/auth/logout', {
        method: 'POST',
      });
    } finally {
      clearAuthentication();
    }
  },

  /**
   * Fetches and validates the profile of the currently authenticated user.
   *
   * @returns The parsed current user record matching {@link userSchema}.
   * @throws {ZodError} If the API response does not match {@link userSchema}.
   */
  async getCurrentUser() {
    const response = await apiClient<unknown>(
      '/auth/me',
      {
        method: 'GET',
      }
    );

    return userSchema.parse(response);
  },

  /**
   * Refreshes and returns the current authenticated user after an explicit
   * social account-linking callback redirects back to the frontend.
   *
   * @returns The parsed current user record matching {@link userSchema}.
   * @throws {ZodError} If the API response does not match {@link userSchema}.
   */
  async refreshCurrentUser() {
    return this.getCurrentUser();
  },
};