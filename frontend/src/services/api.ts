/**
 * ITC-109: Shared Frontend API Client
 *
 * Features:
 * - Centralised API configuration
 * - Bearer token authentication
 * - Automatic access-token renewal
 * - Duplicate refresh prevention
 * - Single request retry
 * - Standardised API errors
 * - Session expiry handling
 */

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  'http://localhost:8000'
).replace(/\/+$/, '');


// -----------------------------------------
// Types
// -----------------------------------------

export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  message?: string;
  errors?: Record<string, string>;
}

interface RefreshResponse {
  access_token: string;
  token_type: string;
}

interface ApiErrorBody {
  detail?: unknown;
  message?: unknown;
  errors?: unknown;
}


// -----------------------------------------
// API Error
// -----------------------------------------

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public errors?: Record<string, string>
  ) {
    super(message);
    this.name = 'ApiError';
  }
}


// -----------------------------------------
// Shared Refresh Promise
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

function isAuthenticationEndpoint(
  endpoint: string
): boolean {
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
// Response Parsing
// -----------------------------------------

async function parseJson(
  response: Response
): Promise<unknown> {
  const text = await response.text();

  if (!text.trim()) {
    return null;
  }

  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new ApiError(
      response.status,
      'Invalid JSON response from server.'
    );
  }
}


// -----------------------------------------
// Error Messages
// -----------------------------------------

function getDefaultErrorMessage(
  status: number
): string {
  switch (status) {
    case 400:
      return 'Bad request. Please check your input.';

    case 401:
      return 'Unauthorized. Please log in.';

    case 403:
      return 'You do not have permission.';

    case 404:
      return 'The requested resource was not found.';

    case 409:
      return 'The resource already exists or conflicts with existing data.';

    case 422:
      return 'Validation failed. Please check your details.';

    case 429:
      return 'Too many requests. Please try again later.';

    case 500:
    case 503:
      return 'Server error. Please try again later.';

    default:
      return `Request failed with status ${status}.`;
  }
}


// -----------------------------------------
// Parse API Errors
// -----------------------------------------

async function createApiError(
  response: Response
): Promise<ApiError> {
  let result: unknown;

  try {
    result = await parseJson(response);
  } catch {
    result = null;
  }

  const body: ApiErrorBody =
    result !== null &&
    typeof result === 'object' &&
    !Array.isArray(result)
      ? result as ApiErrorBody
      : {};

  let message = getDefaultErrorMessage(
    response.status
  );

  if (typeof body.detail === 'string') {
    message = body.detail;
  } else if (typeof body.message === 'string') {
    message = body.message;
  }

  const errors =
    body.errors !== null &&
    typeof body.errors === 'object' &&
    !Array.isArray(body.errors) &&
    Object.values(body.errors).every(
      value => typeof value === 'string'
    )
      ? body.errors as Record<string, string>
      : undefined;

  return new ApiError(
    response.status,
    message,
    errors
  );
}


// -----------------------------------------
// Refresh Access Token
// -----------------------------------------

async function refreshAccessToken(): Promise<string> {
  const response = await fetch(
    `${API_BASE_URL}/auth/refresh`,
    {
      method: 'POST',
      credentials: 'include',
    }
  );

  if (!response.ok) {
    if (response.status === 401) {
      clearAuthentication();

      throw new ApiError(
        401,
        'Session expired. Please log in again.'
      );
    }

    throw await createApiError(response);
  }

  const data: unknown = await parseJson(response);

  if (
    typeof data !== 'object' ||
    data === null ||
    !('access_token' in data) ||
    typeof data.access_token !== 'string' ||
    !data.access_token ||
    !('token_type' in data) ||
    data.token_type !== 'bearer'
  ) {
    throw new ApiError(
      502,
      'Invalid refresh response from server.'
    );
  }

  const refreshData = data as RefreshResponse;

  setAccessToken(refreshData.access_token);

  return refreshData.access_token;
}


// -----------------------------------------
// Prevent Duplicate Refresh Requests
// -----------------------------------------

function getRefreshedToken(): Promise<string> {
  if (!refreshPromise) {
    refreshPromise = refreshAccessToken().finally(
      () => {
        refreshPromise = null;
      }
    );
  }

  return refreshPromise;
}


// -----------------------------------------
// Shared API Client
// -----------------------------------------

export async function apiClient<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {

  const normalizedEndpoint = endpoint.startsWith('/')
    ? endpoint
    : `/${endpoint}`;

  const url = `${API_BASE_URL}${normalizedEndpoint}`;

  const headers = new Headers(options.headers);

  const originalToken = getAccessToken();

  // Set JSON content type for string bodies.
  if (
    typeof options.body === 'string' &&
    !headers.has('Content-Type')
  ) {
    headers.set(
      'Content-Type',
      'application/json'
    );
  }

  // Attach access token.
  if (
    originalToken &&
    !isAuthenticationEndpoint(endpoint)
  ) {
    headers.set(
      'Authorization',
      `Bearer ${originalToken}`
    );
  }

  const config: RequestInit = {
    ...options,
    headers,
    credentials: 'include',
  };

  // ---------------------------------------
  // Initial API Request
  // ---------------------------------------

  let response = await fetch(
    url,
    config
  );

  // ---------------------------------------
  // Access Token Renewal
  // ---------------------------------------

  if (
    response.status === 401 &&
    !isAuthenticationEndpoint(endpoint)
  ) {
    const currentToken = getAccessToken();

    const newToken =
      currentToken &&
      currentToken !== originalToken
        ? currentToken
        : await getRefreshedToken();

    headers.set(
      'Authorization',
      `Bearer ${newToken}`
    );

    // Retry exactly once.
    response = await fetch(
      url,
      {
        ...config,
        headers,
      }
    );
  }

  // ---------------------------------------
  // Handle API Errors
  // ---------------------------------------

  if (!response.ok) {
    throw await createApiError(response);
  }

  // ---------------------------------------
  // Handle Empty Responses
  // ---------------------------------------

  if (
    response.status === 204 ||
    response.status === 205
  ) {
    return undefined as T;
  }

  // ---------------------------------------
  // Return Parsed Data
  // ---------------------------------------

  return await parseJson(response) as T;
}