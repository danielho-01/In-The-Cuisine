import type {
  RegisterRequest,
  LoginRequest,
  AuthResponse,
  LoginResponse,
  User,
} from '../types/auth';

import { apiClient } from './api';


const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ||
  'http://localhost:8000';

// -----------------------------------------
// API Error Type
// -----------------------------------------

interface ApiError {
  detail?: string | Array<{
    loc?: Array<string | number>;
    msg?: string;
  }>;
  message?: string;
  errors?: Record<string, string>;
}

// -----------------------------------------
// Helpers
// -----------------------------------------

function getErrorMessage(
  result: ApiError,
  fallback: string
): string {
  if (typeof result.detail === 'string') {
    return result.detail;
  }

  if (typeof result.message === 'string') {
    return result.message;
  }

  return fallback;
}

async function parseResponse(
  response: Response
): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function getRetryAfterSeconds(
  response: Response
): number | null {
  const header = response.headers.get('Retry-After');

  if (!header) {
    return null;
  }

  const seconds = Number(header);

  if (
    !Number.isFinite(seconds) ||
    seconds < 0
  ) {
    return null;
  }

  return Math.ceil(seconds);
}

// -----------------------------------------
// Authentication Service
// -----------------------------------------

export const authService = {

  // ---------------------------------------
  // Register
  // ---------------------------------------

  async register(
    data: RegisterRequest
  ): Promise<AuthResponse<User>> {
    try {
      const response = await fetch(
        `${API_BASE_URL}/auth/register`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(data),
        }
      );

      const result = await parseResponse(response);

      const body = (
        result !== null &&
        typeof result === 'object'
          ? result
          : {}
      ) as ApiError & {
        data?: User;
      };

      if (!response.ok) {
        return {
          success: false,
          message: getErrorMessage(
            body,
            'Registration failed. Please check your details.'
          ),
          errors: body.errors || {},
        };
      }

      return {
        success: true,
        data: body.data,
      };

    } catch {
      return {
        success: false,
        message:
          'Network error. Please check your connection and try again.',
      };
    }
  },

  // ---------------------------------------
  // Login
  // ---------------------------------------

  async login(
    credentials: LoginRequest
  ): Promise<AuthResponse<LoginResponse>> {
    try {
      const response = await fetch(
        `${API_BASE_URL}/auth/login`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          credentials: 'include',
          body: JSON.stringify(credentials),
        }
      );

      const result = await parseResponse(response);

      const body = (
        result !== null &&
        typeof result === 'object'
          ? result
          : {}
      ) as ApiError;

      // -----------------------------------
      // HTTP 429: Rate limit exceeded
      // -----------------------------------

      if (response.status === 429) {
        const retryAfter =
          getRetryAfterSeconds(response);

        if (retryAfter !== null) {
          const minutes = Math.ceil(
            retryAfter / 60
          );

          return {
            success: false,
            message:
              `Too many login attempts. ` +
              `Please try again in ${minutes} ` +
              `minute${minutes === 1 ? '' : 's'}.`,
          };
        }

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
      // Successful login
      // -----------------------------------

      const loginData = result as LoginResponse;

      if (
        !loginData ||
        typeof loginData.access_token !== 'string' ||
        !loginData.user
      ) {
        return {
          success: false,
          message: 'Invalid login response from server.',
        };
      }

      // Preserve existing token storage behavior.
      localStorage.setItem(
        'access_token',
        loginData.access_token
      );

      localStorage.setItem(
        'user',
        JSON.stringify(loginData.user)
      );

      return {
        success: true,
        data: loginData,
      };

    } catch {
      return {
        success: false,
        message:
          'Network error. Please check your connection and try again.',
      };
    }
  },

  // ---------------------------------------
  // Get Current User Profile
  // ---------------------------------------

  async getCurrentUser(): Promise<User> {
    const response = await apiClient('/auth/me');

    if (!response.ok) {
      throw new Error('Unable to retrieve current user');
    }

    return response.json() as Promise<User>;
  },
};