// frontend\src\services\api.test.ts
import {
  beforeEach,
  afterEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';
import { AxiosHeaders } from 'axios';
import type { AxiosRequestConfig } from 'axios';
import MockAdapter from 'axios-mock-adapter';

import {
  api,
  refreshApi,
  apiClient,
  ApiError,
  clearAuthentication,
  setAuthentication,
  SESSION_EXPIRED_EVENT,
} from './api';

// -----------------------------------------
// Axios Helper
// -----------------------------------------

function getAuthorizationHeader(
  config: AxiosRequestConfig
): string | undefined {
  const headers = config.headers;

  if (!headers) {
    return undefined;
  }

  if (headers instanceof AxiosHeaders) {
    const value = headers.get('Authorization');

    return typeof value === 'string'
      ? value
      : undefined;
  }

  const authorization = Object.entries(headers).find(
    ([key]) => key.toLowerCase() === 'authorization'
  )?.[1];

  return typeof authorization === 'string'
    ? authorization
    : undefined;
}

// -----------------------------------------
// Configuration
// -----------------------------------------

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  'http://localhost:8000'
).replace(/\/+$/, '');

const mock = new MockAdapter(api);
const refreshMock = new MockAdapter(refreshApi);

const testUser = {
  id: 1,
  name: 'Test User',
  email: 'test@example.com',
  phone_number: '+442083661177',
  created_at: '2026-12-23T10:00:00Z',
};

// -----------------------------------------
// Setup
// -----------------------------------------

beforeEach(() => {
  localStorage.clear();
  mock.reset();
  refreshMock.reset();
  vi.clearAllMocks();
});

afterEach(() => {
  mock.reset();
  refreshMock.reset();
  vi.restoreAllMocks();
});

// -----------------------------------------
// Basic API Requests
// -----------------------------------------

describe('apiClient', () => {
  it('returns response data for successful GET requests', async () => {
    mock.onGet(`${API_BASE_URL}/test`).reply(200, {
      message: 'Success',
    });

    const response = await apiClient<{ message: string }>('/test');

    expect(response.message).toBe('Success');
  });

  it('supports successful POST requests', async () => {
    mock.onPost(`${API_BASE_URL}/test`).reply(201, {
      message: 'Created',
    });

    const response = await apiClient<{ message: string }>(
      '/test',
      {
        method: 'POST',
        data: {
          name: 'Test',
        },
      }
    );

    expect(response.message).toBe('Created');
  });

  it('supports endpoints without leading slashes', async () => {
    mock.onGet(`${API_BASE_URL}/test`).reply(200, {
      message: 'Success',
    });

    const response = await apiClient<{ message: string }>('test');

    expect(response.message).toBe('Success');
  });

  it('handles 204 No Content responses', async () => {
    mock.onDelete(`${API_BASE_URL}/test`).reply(204);

    const response = await apiClient<void>('/test', {
      method: 'DELETE',
    });

    expect(response).toBeUndefined();
  });
});

// -----------------------------------------
// Authentication Headers
// -----------------------------------------

describe('authentication headers', () => {
  it('adds a bearer token to protected requests', async () => {
    setAuthentication('test-token', testUser);

    mock.onGet(`${API_BASE_URL}/protected`).reply((config) => {
      expect(
        getAuthorizationHeader(config)
      ).toBe('Bearer test-token');

      return [200, { message: 'Success' }];
    });

    await apiClient('/protected');
  });

  it('does not attach the token to login requests', async () => {
    setAuthentication('test-token', testUser);

    mock.onPost(`${API_BASE_URL}/auth/login`).reply((config) => {
      expect(
        getAuthorizationHeader(config)
      ).toBeUndefined();

      return [200, { message: 'Success' }];
    });

    await apiClient('/auth/login', {
      method: 'POST',
      data: {
        email: 'test@example.com',
        password: 'Password123!',
      },
    });
  });
});

// -----------------------------------------
// HTTP Errors
// -----------------------------------------

describe('HTTP error handling', () => {
  it('converts 400 responses into ApiError', async () => {
    mock.onGet(`${API_BASE_URL}/bad-request`).reply(400, {
      detail: 'Invalid request.',
    });

    await expect(
      apiClient('/bad-request')
    ).rejects.toMatchObject({
      status: 400,
      message: 'Invalid request.',
    });
  });

  it('handles 403 Forbidden', async () => {
    mock.onGet(`${API_BASE_URL}/forbidden`).reply(403);

    await expect(
      apiClient('/forbidden')
    ).rejects.toBeInstanceOf(ApiError);
  });

  it('handles 404 Not Found', async () => {
    mock.onGet(`${API_BASE_URL}/missing`).reply(404);

    await expect(
      apiClient('/missing')
    ).rejects.toMatchObject({
      status: 404,
    });
  });

  it('handles 409 Conflict', async () => {
    mock.onPost(`${API_BASE_URL}/conflict`).reply(409, {
      detail: 'Resource already exists.',
    });

    await expect(
      apiClient('/conflict', {
        method: 'POST',
      })
    ).rejects.toMatchObject({
      status: 409,
      message: 'Resource already exists.',
    });
  });

  it('handles 429 Too Many Requests', async () => {
    mock.onPost(`${API_BASE_URL}/auth/login`).reply(429);

    await expect(
      apiClient('/auth/login', {
        method: 'POST',
      })
    ).rejects.toMatchObject({
      status: 429,
    });
  });

  it('handles server errors', async () => {
    mock.onGet(`${API_BASE_URL}/server-error`).reply(500);

    await expect(
      apiClient('/server-error')
    ).rejects.toMatchObject({
      status: 500,
    });
  });
});

// -----------------------------------------
// FastAPI Validation Errors
// -----------------------------------------

describe('validation errors', () => {
  it('maps FastAPI validation errors to fields', async () => {
    mock.onPost(`${API_BASE_URL}/auth/register`).reply(422, {
      detail: [
        {
          loc: ['body', 'email'],
          msg: 'Invalid email address.',
          type: 'value_error',
        },
        {
          loc: ['body', 'password'],
          msg: 'Password is too short.',
          type: 'value_error',
        },
      ],
    });

    await expect(
      apiClient('/auth/register', {
        method: 'POST',
        data: {},
      })
    ).rejects.toMatchObject({
      status: 422,
      errors: {
        email: 'Invalid email address.',
        password: 'Password is too short.',
      },
    });
  });
});

// -----------------------------------------
// Token Refresh
// -----------------------------------------

describe('token refresh', () => {
  it('refreshes an expired token and retries the request', async () => {
    setAuthentication('expired-token', testUser);

    let requestCount = 0;

    mock.onGet(`${API_BASE_URL}/protected`).reply(() => {
      requestCount++;

      if (requestCount === 1) {
        return [401];
      }

      return [200, { message: 'Success' }];
    });

    refreshMock.onPost(`${API_BASE_URL}/auth/refresh`).reply(200, {
      access_token: 'new-token',
      token_type: 'bearer',
    });

    const response = await apiClient<{ message: string }>(
      '/protected'
    );

    expect(response.message).toBe('Success');
    expect(requestCount).toBe(2);
    expect(localStorage.getItem('access_token')).toBe('new-token');
  });

  it('shares a single refresh request between concurrent calls', async () => {
    setAuthentication('expired-token', testUser);

    let refreshCount = 0;

    mock.onGet(`${API_BASE_URL}/protected`).reply((config) => {
      const authorization = getAuthorizationHeader(config);
      if (authorization === 'Bearer expired-token') {
        return [401];
      }

      return [200, { message: 'Success' }];
    });

    refreshMock.onPost(`${API_BASE_URL}/auth/refresh`).reply(() => {
      refreshCount++;

      return [
        200,
        {
          access_token: 'new-token',
          token_type: 'bearer',
        },
      ];
    });

    const results = await Promise.all([
      apiClient<{ message: string }>('/protected'),
      apiClient<{ message: string }>('/protected'),
      apiClient<{ message: string }>('/protected'),
    ]);

    expect(results).toHaveLength(3);
    expect(results.every((result) => result.message === 'Success')).toBe(
      true
    );

    expect(refreshCount).toBe(1);
  });

  it('expires the session when refresh returns 401', async () => {
    setAuthentication('expired-token', testUser);

    const listener = vi.fn();

    window.addEventListener(
      SESSION_EXPIRED_EVENT,
      listener
    );

    try {
      mock.onGet(`${API_BASE_URL}/protected`).reply(401);

      refreshMock.onPost(`${API_BASE_URL}/auth/refresh`).reply(401);

      await expect(
        apiClient('/protected')
      ).rejects.toMatchObject({
        status: 401,
      });

      expect(localStorage.getItem('access_token')).toBeNull();
      expect(localStorage.getItem('user')).toBeNull();
      expect(listener).toHaveBeenCalledTimes(1);
    } finally {
      window.removeEventListener(
        SESSION_EXPIRED_EVENT,
        listener
      );
    }
  });

  it('expires the session when the retried request returns 401', async () => {
    setAuthentication('expired-token', testUser);

    const listener = vi.fn();

    window.addEventListener(
      SESSION_EXPIRED_EVENT,
      listener
    );

    try {
      mock.onGet(`${API_BASE_URL}/protected`).reply(401);

      refreshMock.onPost(`${API_BASE_URL}/auth/refresh`).reply(200, {
        access_token: 'new-token',
        token_type: 'bearer',
      });

      await expect(
        apiClient('/protected')
      ).rejects.toMatchObject({
        status: 401,
      });

      expect(localStorage.getItem('access_token')).toBeNull();
      expect(listener).toHaveBeenCalledTimes(1);
    } finally {
      window.removeEventListener(
        SESSION_EXPIRED_EVENT,
        listener
      );
    }
  });
});

// -----------------------------------------
// Logout and Session State
// -----------------------------------------

describe('authentication state', () => {
  it('stores authentication information', () => {
    setAuthentication('test-token', testUser);

    expect(localStorage.getItem('access_token')).toBe('test-token');

    expect(JSON.parse(localStorage.getItem('user') ?? '{}')).toEqual(
      testUser
    );
  });

  it('clears authentication information', () => {
    setAuthentication('test-token', testUser);

    clearAuthentication();

    expect(localStorage.getItem('access_token')).toBeNull();
    expect(localStorage.getItem('user')).toBeNull();
  });

  it('does not refresh tokens during logout', async () => {
    setAuthentication('test-token', testUser);

    let refreshCount = 0;

    mock.onPost(`${API_BASE_URL}/auth/logout`).reply(200, {
      message: 'Logged out.',
    });

    refreshMock.onPost(`${API_BASE_URL}/auth/refresh`).reply(() => {
      refreshCount++;
      return [200, {}];
    });

    await apiClient('/auth/logout', {
      method: 'POST',
    });

    expect(refreshCount).toBe(0);
  });
});