// Communication with the backend API, including authentication handling, error normalization, and request/response interceptors.
import axios, {
  AxiosHeaders,
  type AxiosRequestConfig,
  type InternalAxiosRequestConfig,
} from 'axios';

// -----------------------------------------
// Configuration
// -----------------------------------------

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  'http://localhost:8000'
).replace(/\/+$/, '');

const DEFAULT_TIMEOUT_MS = 30000;

export const SESSION_EXPIRED_EVENT =
  'auth:session-expired';

// -----------------------------------------
// Types
// -----------------------------------------

interface ApiErrorBody {
  detail?: unknown;
  message?: unknown;
  errors?: unknown;
}

interface TokenResponse {
  access_token: string;
  token_type: 'bearer';
}

interface RetryConfig extends InternalAxiosRequestConfig {
  _retry?: boolean;
}

// -----------------------------------------
// API Error
// -----------------------------------------

export class ApiError extends Error {
  status: number;
  errors?: Record<string, string>;

  constructor(
    status: number,
    message: string,
    errors?: Record<string, string>
  ) {
    super(message);

    this.name = 'ApiError';
    this.status = status;
    this.errors = errors;
  }
}

// -----------------------------------------
// Default Error Messages
// -----------------------------------------

const HTTP_ERROR_MESSAGES: Record<number, string> = {
  0: 'Network error. Please check your connection.',
  400: 'Bad request. Please check your input.',
  401: 'Unauthorized. Please log in.',
  403: 'You do not have permission.',
  404: 'The requested resource was not found.',
  409: 'Resource conflict.',
  422: 'Validation failed. Please check your details.',
  429: 'Too many requests. Please try again later.',
  500: 'Server error. Please try again later.',
  503: 'Service unavailable.',
};

function getDefaultErrorMessage(status: number): string {
  return (
    HTTP_ERROR_MESSAGES[status] ??
    `Request failed with status ${status}.`
  );
}

// -----------------------------------------
// Authentication State
// -----------------------------------------

let refreshPromise: Promise<string> | null = null;
let authVersion = 0;

export function getAccessToken(): string | null {
  return localStorage.getItem('access_token');
}

export function setAuthentication(
  token: string,
  user: unknown
): void {
  authVersion++;

  localStorage.setItem('access_token', token);
  localStorage.setItem('user', JSON.stringify(user));
}

export function clearAuthentication(): void {
  authVersion++;

  localStorage.removeItem('access_token');
  localStorage.removeItem('user');
}

function expireSession(): void {
  const wasAuthenticated =
    getAccessToken() !== null ||
    localStorage.getItem('user') !== null;

  clearAuthentication();

  if (wasAuthenticated) {
    window.dispatchEvent(
      new Event(SESSION_EXPIRED_EVENT)
    );
  }
}

// -----------------------------------------
// Validation Error Mapping
// -----------------------------------------

function mapValidationDetail(
  detail: unknown[]
): Record<string, string> {
  const errors: Record<string, string> = {};

  for (const item of detail) {
    if (
      item === null ||
      typeof item !== 'object' ||
      !('msg' in item) ||
      typeof item.msg !== 'string'
    ) {
      continue;
    }

    const loc =
      'loc' in item && Array.isArray(item.loc)
        ? item.loc
        : [];

    const field =
      loc.length > 0
        ? String(loc[loc.length - 1])
        : 'general';

    if (!Object.hasOwn(errors, field)) {
      Object.defineProperty(errors, field, {
        value: item.msg,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
  }

  return errors;
}

// -----------------------------------------
// Normalize Axios Errors
// -----------------------------------------

function normalizeAxiosError(error: unknown): ApiError {
  if (error instanceof ApiError) {
    return error;
  }

  if (!axios.isAxiosError(error)) {
    return new ApiError(0, 'Unexpected application error.');
  }

  if (error.code === 'ERR_CANCELED') {
    return new ApiError(0, 'Request was cancelled.');
  }

  if (error.code === 'ECONNABORTED') {
    return new ApiError(
      0,
      'Request timed out. Please try again.'
    );
  }

  const status = error.response?.status ?? 0;
  const data: unknown = error.response?.data;

  const body: ApiErrorBody =
    data !== null &&
    typeof data === 'object' &&
    !Array.isArray(data)
      ? (data as ApiErrorBody)
      : {};

  let message = getDefaultErrorMessage(status);
  let errors: Record<string, string> | undefined;

  if (typeof body.detail === 'string') {
    message = body.detail;
  } else if (Array.isArray(body.detail)) {
    errors = mapValidationDetail(body.detail);
  } else if (typeof body.message === 'string') {
    message = body.message;
  }

  if (
    !errors &&
    body.errors !== null &&
    typeof body.errors === 'object' &&
    !Array.isArray(body.errors) &&
    Object.values(body.errors).every(
      (value) => typeof value === 'string'
    )
  ) {
    errors = body.errors as Record<string, string>;
  }

  return new ApiError(status, message, errors);
}

// -----------------------------------------
// Axios Instances
// -----------------------------------------

export const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: DEFAULT_TIMEOUT_MS,
  withCredentials: true,
});

export const refreshApi = axios.create({
  baseURL: API_BASE_URL,
  timeout: DEFAULT_TIMEOUT_MS,
  withCredentials: true,
});

// -----------------------------------------
// Authentication Endpoint Check
// -----------------------------------------

function isAuthenticationEndpoint(url = ''): boolean {
  const path = ('/' + url.replace(/^\/+/, ''))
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
// Request Interceptor
// -----------------------------------------

api.interceptors.request.use((config) => {
  const token = getAccessToken();

  if (token && !isAuthenticationEndpoint(config.url)) {
    config.headers.set(
      'Authorization',
      `Bearer ${token}`
    );
  }

  return config;
});

// -----------------------------------------
// Refresh Access Token
// -----------------------------------------

async function refreshAccessToken(): Promise<string> {
  const version = authVersion;

  try {
    const response = await refreshApi.post<TokenResponse>(
      '/auth/refresh'
    );

    const data = response.data;

    if (
      !data ||
      typeof data.access_token !== 'string' ||
      !data.access_token ||
      data.token_type !== 'bearer'
    ) {
      throw new ApiError(
        502,
        'Invalid refresh response from server.'
      );
    }

    if (version !== authVersion) {
      throw new ApiError(
        401,
        'Authentication changed during refresh.'
      );
    }

    localStorage.setItem(
      'access_token',
      data.access_token
    );

    return data.access_token;
  } catch (error) {
    if (
      axios.isAxiosError(error) &&
      [401, 403].includes(error.response?.status ?? 0) &&
      version === authVersion
    ) {
      expireSession();
    }

    throw normalizeAxiosError(error);
  }
}

function getRefreshedToken(): Promise<string> {
  if (!refreshPromise) {
    const pending = refreshAccessToken();

    refreshPromise = pending;

    void pending.finally(() => {
      if (refreshPromise === pending) {
        refreshPromise = null;
      }
    }).catch(() => undefined);
  }

  return refreshPromise;
}

// -----------------------------------------
// Response Interceptor
// -----------------------------------------

api.interceptors.response.use(
  (response) => response,

  async (error: unknown) => {
    if (!axios.isAxiosError(error)) {
      return Promise.reject(normalizeAxiosError(error));
    }

    const originalRequest = error.config as
      | RetryConfig
      | undefined;

    if (
      error.response?.status !== 401 ||
      !originalRequest ||
      isAuthenticationEndpoint(originalRequest.url)
    ) {
      return Promise.reject(normalizeAxiosError(error));
    }

    if (originalRequest._retry) {
      expireSession();

      return Promise.reject(
        new ApiError(
          401,
          'Session expired. Please log in again.'
        )
      );
    }

    originalRequest._retry = true;

    try {
      const token = await getRefreshedToken();

      originalRequest.headers =
        AxiosHeaders.from(originalRequest.headers);

      originalRequest.headers.set(
        'Authorization',
        `Bearer ${token}`
      );

      return await api(originalRequest);
    } catch (refreshError) {
      return Promise.reject(
        normalizeAxiosError(refreshError)
      );
    }
  }
);

// -----------------------------------------
// Shared API Client
// -----------------------------------------

export async function apiClient<T>(
  endpoint: string,
  options: AxiosRequestConfig = {}
): Promise<T> {
  const response = await api.request<T>({
    ...options,
    url: endpoint.startsWith('/')
      ? endpoint
      : `/${endpoint}`,
  });

  return response.data;
}