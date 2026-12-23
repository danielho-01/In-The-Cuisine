export interface RegisterRequest {
  fullName: string;
  email: string;
  ukPhoneNumber: string;
  password: string;
  passwordConfirmation: string;
}

export interface User {
  id: string;
  fullName: string;
  email: string;
  ukPhoneNumber: string;
  createdAt: string;
}

export interface AuthResponse {
  success: boolean;
  data?: User;
  message?: string;
  errors?: Record<string, string>;
}