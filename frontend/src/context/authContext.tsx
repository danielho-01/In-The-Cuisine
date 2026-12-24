import { apiClient, ApiError } from './api';
import type {
  LoginRequest,
  RegisterRequest,
  LoginResponse,
  User,
} from '../types/auth';


export const authService = {
  async register(data: RegisterRequest): Promise<User> {
    return apiClient<User>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async login(data: LoginRequest): Promise<LoginResponse> {
    let result: LoginResponse;

    try {
        result = await apiClient<LoginResponse>('/auth/login', {
            method: 'POST',
            body: JSON.stringify(data),
        });
        } catch (err) {
        if (err instanceof ApiError) {
            if (err.status === 429) {
            throw new Error('Too many login attempts. Please try again later.');
            }
            if (err.status === 401 || err.status === 400) {
            throw new Error('Invalid email or password.');
            }
            throw new Error('Login failed. Please try again.');
        }

        throw err;
    }


    if (
      !result ||
      typeof result.access_token !== 'string' ||
      !result.access_token ||
      result.token_type !== 'bearer' ||
      !result.user ||
      typeof result.user.id === 'undefined' ||
      typeof result.user.email !== 'string'
    ) {
      throw new Error('Invalid login response structure from server.');
    }

    localStorage.setItem('access_token', result.access_token);
    localStorage.setItem('user', JSON.stringify(result.user));

    return result;
  },

  async logout(): Promise<void> {
    try {
      await apiClient<{ message: string }>('/auth/logout', {
        method: 'POST',
      });
    } catch (err) {
      console.warn('Server-side logout warning:', err);
    } finally {
      localStorage.removeItem('access_token');
      localStorage.removeItem('user');
    }
  },

  async getCurrentUser(): Promise<User> {
    return apiClient<User>('/auth/me', {
      method: 'GET',
    });
  },
};