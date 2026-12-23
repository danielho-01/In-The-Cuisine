/**
 * ITC-109: Shared Frontend API Client
 * 
 * Centralised API client supporting:
 * - Bearer token authentication
 * - Automatic access-token renewal
 * - Duplicate refresh prevention
 * - Single retry after successful renewal
 * - Refresh response validation
 * - Session expiry handling
 */

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ||
  'http://localhost:8000';

// -----------------------------------------
// Types
// -----------------------------------------

export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  message?: string;
  errors?: Record<string, string>;
}

// -----------------------------------------
// Shared Refresh Promise (Deduplication)
// -----------------------------------------

let refreshPromise: Promise<string> | null = null;

// -----------------------------------------
// Authentication Helpers
// -----------------------------------------

function getAccessToken(): string | null {
  return localStorage.getItem('access_token');
}

function setAccessToken(token: string): void {
  localStorage.setItem('access_token', token);
}

function clearAuthentication(): void {
  localStorage.removeItem('access_token');
  localStorage.removeItem('user');
}

// -----------------------------------------
// Authentication Endpoint Check
// -----------------------------------------

function isAuthenticationEndpoint(endpoint: string): boolean {
  const path = (
    '/' + endpoint.replace(/^\/+/, '')
  )
    .split(/[?#]/, 1)[0]
    .replace(/\/$/, '');

  return [
    '/auth/login',
    '/auth/register',
    '/auth/refresh',
    '/auth/logout',
  ].includes(path);
}



// -----------------------------------------
// Refresh Access Token
// -----------------------------------------

async function refreshAccessToken(): Promise<string> {
  const response = await fetch(
    `${API_BASE_URL}/auth/refresh`,
    {
      method: 'POST',
      credentials: 'include', // Sends HttpOnly refresh token cookie
    }
  );

  if (!response.ok) {
    if (response.status === 401) {
      clearAuthentication();
      throw new Error('Session expired. Please log in again.');
    }

    throw new Error('Unable to refresh session');
  }

  const data: unknown = await response.json();

  if (
    typeof data !== 'object' ||
    data === null ||
    !('access_token' in data) ||
    typeof data.access_token !== 'string' ||
    !data.access_token ||
    !('token_type' in data) ||
    data.token_type !== 'bearer'
  ) {
    throw new Error('Invalid refresh response payload');
  }

  setAccessToken(data.access_token);
  return data.access_token;
}

// -----------------------------------------
// Prevent Duplicate Refresh Requests
// -----------------------------------------

function getRefreshedToken(): Promise<string> {
  if (!refreshPromise) {
    refreshPromise = refreshAccessToken().finally(() => {
      refreshPromise = null;
    });
  }

  return refreshPromise;
}

// -----------------------------------------
// Shared API Client
// -----------------------------------------

export async function apiClient(
  endpoint: string,
  options: RequestInit = {}
): Promise<Response> {
  const url = `${API_BASE_URL}${
    endpoint.startsWith('/') ? endpoint : `/${endpoint}`
  }`;

  const headers = new Headers(options.headers);
  const token = getAccessToken();

  if (
    typeof options.body === 'string' &&
    !headers.has('Content-Type')
  ) {
    headers.set('Content-Type', 'application/json');
  }

  if (token && !isAuthenticationEndpoint(endpoint)) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const config: RequestInit = {
    ...options,
    headers,
    credentials: 'include',
  };

  let response = await fetch(url, config);

  if (isAuthenticationEndpoint(endpoint)) {
    return response;
  }

  if (response.status !== 401) {
    return response;
  }

  const currentToken = getAccessToken();
  const newToken =
    currentToken && currentToken !== token
      ? currentToken
      : await getRefreshedToken();

  headers.set('Authorization', `Bearer ${newToken}`);

  response = await fetch(url, {
    ...config,
    headers,
  });

  return response;
}