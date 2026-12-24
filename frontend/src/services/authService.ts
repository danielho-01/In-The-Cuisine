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

export const authService = {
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

  async logout(): Promise<void> {
    try {
      await apiClient('/auth/logout', {
        method: 'POST',
      });
    } finally {
      clearAuthentication();
    }
  },

  async getCurrentUser() {
    const response = await apiClient<unknown>(
      '/auth/me',
      {
        method: 'GET',
      }
    );

    return userSchema.parse(response);
  },
};