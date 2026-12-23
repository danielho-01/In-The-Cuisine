export interface RegisterRequest {
  name: string;
  email: string;
  phone_number: string;
  password: string;
  confirm_password: string;
}

export interface User {
  id: string;
  name: string;
  email: string;
  phone_number: string;
  createdAt: string;
}

export interface AuthResponse {
  success: boolean;
  data?: User;
  message?: string;
  errors?: Record<string, string>;
}