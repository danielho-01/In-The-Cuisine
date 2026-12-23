import { apiClient } from './api';

import type {
  LoginRequest,
  RegisterRequest,
  LoginResponse,
  User,
} from '../types/auth';


/**
 * Authentication Service
 *
 * Handles:
 * - Customer registration
 * - Email/password login
 * - Logout
 * - Current user profile
 *
 * Uses the shared API client from ITC-109.
 */

export const authService = {

  // ---------------------------------------
  // Register
  // ---------------------------------------

  async register(
    data: RegisterRequest
  ): Promise<User> {
    return apiClient<User>(
      '/auth/register',
      {
        method: 'POST',
        body: JSON.stringify(data),
      }
    );
  },


  // ---------------------------------------
  // Login
  // ---------------------------------------

  async login(
    data: LoginRequest
  ): Promise<LoginResponse> {
    const result = await apiClient<LoginResponse>(
      '/auth/login',
      {
        method: 'POST',
        body: JSON.stringify(data),
      }
    );

    if (
      !result.access_token ||
      !result.user ||
      result.token_type !== 'bearer'
    ) {
      throw new Error(
        'Invalid login response from server.'
      );
    }

    // Store access token
    localStorage.setItem(
      'access_token',
      result.access_token
    );

    // Store user information
    localStorage.setItem(
      'user',
      JSON.stringify(result.user)
    );

    return result;
  },


  // ---------------------------------------
  // Logout
  // ---------------------------------------

  async logout(): Promise<void> {
    try {
      await apiClient<{ message: string }>(
        '/auth/logout',
        {
          method: 'POST',
        }
      );

    } finally {
      // Always clear local authentication data.
      localStorage.removeItem(
        'access_token'
      );

      localStorage.removeItem(
        'user'
      );
    }
  },


  // ---------------------------------------
  // Current User
  // ---------------------------------------

  async getCurrentUser(): Promise<User> {
    return apiClient<User>(
      '/auth/me',
      {
        method: 'GET',
      }
    );
  },
};