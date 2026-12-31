import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

import {
  authService,
  startSocialLink,
  type SocialProvider,
} from "../authService";
import {
  apiClient,
  setAuthentication,
  clearAuthentication,
} from "../api";

// Hoisted mocks for apiClient and auth state helpers
const { mockApiClient, mockSetAuthentication, mockClearAuthentication } =
  vi.hoisted(() => ({
    mockApiClient: vi.fn(),
    mockSetAuthentication: vi.fn(),
    mockClearAuthentication: vi.fn(),
  }));

vi.mock("../api", () => ({
  apiClient: (...args: unknown[]) => mockApiClient(...args),
  setAuthentication: (...args: unknown[]) => mockSetAuthentication(...args),
  clearAuthentication: (...args: unknown[]) =>
    mockClearAuthentication(...args),
}));

/** Sample valid user payload matching `userSchema`. */
const SAMPLE_USER = {
  id: 17,
  email: "customer@example.com",
  name: "Customer User",
};

/**
 * Unit tests for {@link authService} and {@link startSocialLink}, covering
 * explicit account-link URL construction, sign-in state persistence, logout
 * cleanup, and user profile refreshing.
 */
describe("authService", () => {
  const originalLocation = window.location;
  const assignMock = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    vi.unstubAllEnvs();

    Object.defineProperty(window, "location", {
      configurable: true,
      value: {
        ...originalLocation,
        assign: assignMock,
      },
    });
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: originalLocation,
    });
  });

  /**
   * Verifies `startSocialLink` builds the default backend link URL for each
   * supported provider when `VITE_API_BASE_URL` is unset.
   */
  it.each<SocialProvider>(["google", "microsoft"])(
    "constructs the default link URL for %s",
    (provider) => {
      startSocialLink(provider);

      expect(assignMock).toHaveBeenCalledTimes(1);
      expect(assignMock).toHaveBeenCalledWith(
        `http://localhost:8000/auth/social/link/${provider}`
      );
    }
  );

  /**
   * Verifies `startSocialLink` strips trailing slashes from a configured
   * `VITE_API_BASE_URL` before appending `/auth/social/link/{provider}`.
   */
  it("normalizes trailing slashes in VITE_API_BASE_URL for startSocialLink", () => {
    vi.stubEnv("VITE_API_BASE_URL", "https://api.example.com///");

    startSocialLink("google");

    expect(assignMock).toHaveBeenCalledWith(
      "https://api.example.com/auth/social/link/google"
    );
  });

  /**
   * Verifies `login` posts credentials, parses the response, persists the
   * access token and user via `setAuthentication`, and returns the result.
   */
  it("logs in, stores authentication state, and returns parsed session data", async () => {
    const loginPayload = {
      access_token: "jwt-token-123",
      token_type: "bearer",
      user: SAMPLE_USER,
    };

    mockApiClient.mockResolvedValueOnce(loginPayload);

    const credentials = {
      email: "customer@example.com",
      password: "securepassword123",
    };

    const result = await authService.login(credentials);

    expect(mockApiClient).toHaveBeenCalledWith("/auth/login", {
      method: "POST",
      data: credentials,
    });
    expect(mockSetAuthentication).toHaveBeenCalledWith(
      "jwt-token-123",
      SAMPLE_USER
    );
    expect(result).toEqual(loginPayload);
  });

  /**
   * Verifies `logout` posts to `/auth/logout` and clears local client
   * authentication state.
   */
  it("calls /auth/logout and clears authentication state on logout", async () => {
    mockApiClient.mockResolvedValueOnce(undefined);

    await authService.logout();

    expect(mockApiClient).toHaveBeenCalledWith("/auth/logout", {
      method: "POST",
    });
    expect(mockClearAuthentication).toHaveBeenCalledTimes(1);
  });

  /**
   * Verifies `logout` still clears local client authentication state when the
   * backend request rejects.
   */
  it("clears authentication state even when /auth/logout fails", async () => {
    mockApiClient.mockRejectedValueOnce(new Error("Network error"));

    await expect(authService.logout()).rejects.toThrow("Network error");
    expect(mockClearAuthentication).toHaveBeenCalledTimes(1);
  });

  /**
   * Verifies `refreshCurrentUser` fetches `/auth/me` and returns the parsed
   * current user record.
   */
  it("fetches and returns the updated current user on refreshCurrentUser", async () => {
    mockApiClient.mockResolvedValueOnce(SAMPLE_USER);

    const user = await authService.refreshCurrentUser();

    expect(apiClient).toHaveBeenCalledWith("/auth/me", {
      method: "GET",
    });
    expect(user).toEqual(SAMPLE_USER);
  });
});