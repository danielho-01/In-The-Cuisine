import type { z } from 'zod';
import type { userSchema } from './authSchemas';

export type User = z.infer<typeof userSchema>;

// -----------------------------------------
// Registration
// -----------------------------------------

export interface RegisterRequest {
  name: string;
  email: string;
  phone_number: string;
  password: string;
  confirm_password: string;
}

// -----------------------------------------
// Login
// -----------------------------------------

export interface LoginRequest {
  email: string;
  password: string;
}

// -----------------------------------------
// User
// -----------------------------------------

// Superceeded by zod interface
// export interface User {
//   id: number;
//   name: string;
//   email: string;
//   phone_number: string | null;
//   created_at: string;
// }

// -----------------------------------------
// Authentication Token
// -----------------------------------------

export interface TokenResponse {
  access_token: string;
  token_type: 'bearer';
}

// -----------------------------------------
// Login Response
// -----------------------------------------

export interface LoginResponse extends TokenResponse {
  user: User;
}

// -----------------------------------------
// Standard Frontend Response
// -----------------------------------------

export interface AuthResponse<T = User> {
  success: boolean;
  data?: T;
  message?: string;
  errors?: Record<string, string>;
}