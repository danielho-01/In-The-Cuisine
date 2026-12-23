/**
 * @vitest-environment jsdom
 */

import {
  describe,
  it,
  expect,
  beforeEach,
  afterEach,
  vi,
} from 'vitest';

import { apiClient } from './api';


// -----------------------------------------
// Test Helpers
// -----------------------------------------

function mockResponse(
  status: number,
  data: unknown = {}
): Response {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        'Content-Type': 'application/json',
      },
    }
  );
}

function getHeaders(callIndex: number): Headers {
  const fetchMock = vi.mocked(fetch);

  const options = fetchMock.mock.calls[
    callIndex
  ][1];

  return new Headers(options?.headers);
}


// -----------------------------------------
// Setup
// -----------------------------------------

beforeEach(() => {
  localStorage.clear();

  vi.stubGlobal(
    'fetch',
    vi.fn()
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});


// -----------------------------------------
// Tests
// -----------------------------------------

describe('ITC-109: Shared API Client', () => {

  // ---------------------------------------
  // Test 1: Valid access token
  // ---------------------------------------

  it('attaches a bearer token to protected requests', async () => {
    localStorage.setItem(
      'access_token',
      'valid-token'
    );

    vi.mocked(fetch).mockResolvedValue(
      mockResponse(200, { id: 1 })
    );

    const response = await apiClient('/auth/me');

    expect(response.status).toBe(200);

    const headers = getHeaders(0);

    expect(
      headers.get('Authorization')
    ).toBe('Bearer valid-token');
  });


  // ---------------------------------------
  // Test 2: No access token
  // ---------------------------------------

  it('sends requests without an Authorization header when no token exists', async () => {
    vi.mocked(fetch).mockResolvedValue(
      mockResponse(200)
    );

    const response = await apiClient('/restaurants');

    expect(response.status).toBe(200);

    const headers = getHeaders(0);

    expect(
      headers.has('Authorization')
    ).toBe(false);
  });


  // ---------------------------------------
  // Test 3: Successful API request
  // ---------------------------------------

  it('returns successful responses without refreshing', async () => {
    localStorage.setItem(
      'access_token',
      'valid-token'
    );

    vi.mocked(fetch).mockResolvedValue(
      mockResponse(200, {
        name: 'Test Restaurant',
      })
    );

    const response = await apiClient('/restaurants');

    expect(response.status).toBe(200);

    expect(
      vi.mocked(fetch)
    ).toHaveBeenCalledTimes(1);
  });


  // ---------------------------------------
  // Test 4: Expired access token
  // ---------------------------------------

  it('refreshes an expired access token and retries the request', async () => {
    localStorage.setItem(
      'access_token',
      'expired-token'
    );

    vi.mocked(fetch)
      .mockResolvedValueOnce(
        mockResponse(401)
      )
      .mockResolvedValueOnce(
        mockResponse(200, {
          access_token: 'new-token',
          token_type: 'bearer',
        })
      )
      .mockResolvedValueOnce(
        mockResponse(200, {
          id: 1,
        })
      );

    const response = await apiClient('/auth/me');

    expect(response.status).toBe(200);

    expect(
      localStorage.getItem('access_token')
    ).toBe('new-token');

    expect(
      vi.mocked(fetch)
    ).toHaveBeenCalledTimes(3);

    const retryHeaders = getHeaders(2);

    expect(
      retryHeaders.get('Authorization')
    ).toBe('Bearer new-token');
  });


  // ---------------------------------------
  // Test 5: Duplicate refresh prevention
  // ---------------------------------------

  it('uses one refresh request for simultaneous expired-token responses', async () => {
    localStorage.setItem(
      'access_token',
      'expired-token'
    );

    let refreshCalls = 0;

    vi.mocked(fetch).mockImplementation(
      async (input, options) => {
        const url = String(input);

        if (url.endsWith('/auth/refresh')) {
          refreshCalls++;

          return mockResponse(200, {
            access_token: 'renewed-token',
            token_type: 'bearer',
          });
        }

        const headers = new Headers(
          options?.headers
        );

        const authorization = headers.get(
          'Authorization'
        );

        if (
          authorization ===
          'Bearer expired-token'
        ) {
          return mockResponse(401);
        }

        return mockResponse(200);
      }
    );

    const responses = await Promise.all([
      apiClient('/auth/me'),
      apiClient('/restaurants'),
      apiClient('/menu-items'),
    ]);

    expect(refreshCalls).toBe(1);

    expect(
      responses.every(
        response => response.status === 200
      )
    ).toBe(true);

    expect(
      localStorage.getItem('access_token')
    ).toBe('renewed-token');
  });


  // ---------------------------------------
  // Test 6: Invalid refresh token
  // ---------------------------------------

  it('clears authentication when refresh returns 401', async () => {
    localStorage.setItem(
      'access_token',
      'expired-token'
    );

    localStorage.setItem(
      'user',
      JSON.stringify({ id: 1 })
    );

    vi.mocked(fetch)
      .mockResolvedValueOnce(
        mockResponse(401)
      )
      .mockResolvedValueOnce(
        mockResponse(401)
      );

    await expect(
      apiClient('/auth/me')
    ).rejects.toThrow(
      'Session expired. Please log in again.'
    );

    expect(
      localStorage.getItem('access_token')
    ).toBeNull();

    expect(
      localStorage.getItem('user')
    ).toBeNull();
  });


  // ---------------------------------------
  // Test 7: Temporary authentication failure
  // ---------------------------------------

  it('preserves authentication when refresh returns 503', async () => {
    localStorage.setItem(
      'access_token',
      'expired-token'
    );

    localStorage.setItem(
      'user',
      JSON.stringify({ id: 1 })
    );

    vi.mocked(fetch)
      .mockResolvedValueOnce(
        mockResponse(401)
      )
      .mockResolvedValueOnce(
        mockResponse(503)
      );

    await expect(
      apiClient('/auth/me')
    ).rejects.toThrow(
      'Unable to refresh session'
    );

    expect(
      localStorage.getItem('access_token')
    ).toBe('expired-token');

    expect(
      localStorage.getItem('user')
    ).not.toBeNull();
  });


  // ---------------------------------------
  // Test 8: Login exclusion
  // ---------------------------------------

  it('does not refresh when login returns 401', async () => {
    vi.mocked(fetch).mockResolvedValue(
      mockResponse(401)
    );

    const response = await apiClient(
      '/auth/login',
      {
        method: 'POST',
        body: JSON.stringify({
          email: 'customer@example.com',
          password: 'WrongPassword123!',
        }),
      }
    );

    expect(response.status).toBe(401);

    expect(
      vi.mocked(fetch)
    ).toHaveBeenCalledTimes(1);
  });


  // ---------------------------------------
  // Test 9: Invalid refresh response
  // ---------------------------------------

  it('rejects an invalid refresh response', async () => {
    localStorage.setItem(
      'access_token',
      'expired-token'
    );

    vi.mocked(fetch)
      .mockResolvedValueOnce(
        mockResponse(401)
      )
      .mockResolvedValueOnce(
        mockResponse(200, {
          access_token: '',
          token_type: 'bearer',
        })
      );

    await expect(
      apiClient('/auth/me')
    ).rejects.toThrow(
      'Invalid refresh response payload'
    );

    expect(
      localStorage.getItem('access_token')
    ).toBe('expired-token');
  });


  // ---------------------------------------
  // Test 10: Single retry
  // ---------------------------------------

  it('does not refresh repeatedly when the retried request returns 401', async () => {
    localStorage.setItem(
      'access_token',
      'expired-token'
    );

    vi.mocked(fetch)
      .mockResolvedValueOnce(
        mockResponse(401)
      )
      .mockResolvedValueOnce(
        mockResponse(200, {
          access_token: 'new-token',
          token_type: 'bearer',
        })
      )
      .mockResolvedValueOnce(
        mockResponse(401)
      );

    const response = await apiClient('/auth/me');

    expect(response.status).toBe(401);

    expect(
      vi.mocked(fetch)
    ).toHaveBeenCalledTimes(3);
  });

});
