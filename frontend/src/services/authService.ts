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

        return {
          success: false,
          message:
            'Too many login attempts. Please try again later.',
        };
      }

      // -----------------------------------
      // HTTP 401: Invalid credentials
      // -----------------------------------

      if (response.status === 401) {
        return {
          success: false,
          message: 'Invalid email or password.',
        };
      }

      // -----------------------------------
      // Other API errors
      // -----------------------------------

      if (!response.ok) {
        return {
          success: false,
          message: getErrorMessage(
            body,
            'Login failed. Please try again.'
          ),
        };
      }

      // -----------------------------------
      // Successful login validation & storage
      // -----------------------------------

      const loginData = result as LoginResponse;

      if (
        !loginData ||
        typeof loginData.access_token !== 'string' ||
        !loginData.access_token ||
        loginData.token_type !== 'bearer' ||
        !loginData.user ||
        typeof loginData.user.id !== 'number' ||
        typeof loginData.user.email !== 'string'
      ) {
        return {
          success: false,
          message: 'Invalid login response from server.',
        };
      }

      // Save access token
      localStorage.setItem(
        'access_token',
        loginData.access_token
      );

      // Save user information
      localStorage.setItem(
        'user',
        JSON.stringify(loginData.user)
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