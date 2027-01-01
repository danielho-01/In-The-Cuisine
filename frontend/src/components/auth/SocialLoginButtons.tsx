import React from "react";

/**
 * Supported social authentication provider.
 */
type SocialProvider = "google";

/**
 * API base URL configured through the Vite environment.
 *
 * @remarks
 * Production environments must explicitly define VITE_API_URL.
 */
const configuredApiUrl = import.meta.env.VITE_API_URL?.trim();

/**
 * Resolves and validates the backend API base URL.
 *
 * @remarks
 * In development, the application defaults to the local FastAPI
 * backend when VITE_API_URL is not configured.
 *
 * Production environments require an explicitly configured HTTPS URL.
 *
 * URLs containing embedded credentials are rejected.
 *
 * @returns The validated API base URL without trailing slashes.
 *
 * @throws {Error}
 * If VITE_API_URL is missing in production, malformed, uses an
 * unsupported protocol, contains credentials, or does not use
 * HTTPS in production.
 */
function getApiBaseUrl(): string {
  if (!configuredApiUrl) {
    if (import.meta.env.PROD) {
      throw new Error(
        "VITE_API_URL must be explicitly configured in production."
      );
    }

    return "http://localhost:8000";
  }

  let apiUrl: URL;

  try {
    apiUrl = new URL(configuredApiUrl);
  } catch {
    throw new Error(
      "VITE_API_URL must be a valid absolute URL."
    );
  }

  if (
    !["http:", "https:"].includes(apiUrl.protocol) ||
    apiUrl.username ||
    apiUrl.password
  ) {
    throw new Error(
      "VITE_API_URL must use HTTP or HTTPS and contain no credentials."
    );
  }

  if (import.meta.env.PROD && apiUrl.protocol !== "https:") {
    throw new Error(
      "VITE_API_URL must use HTTPS in production."
    );
  }

  return apiUrl.toString().replace(/\/+$/, "");
}

/**
 * Validated backend API base URL.
 *
 * @remarks
 * Evaluated once when the module is initialized.
 */
const API_BASE_URL = getApiBaseUrl();

/**
 * Builds the backend authorization endpoint for a social provider.
 *
 * @param provider - Supported social authentication provider.
 *
 * @returns The absolute URL used to initiate social authentication.
 *
 * @example
 * ```ts
 * const loginUrl = getSocialLoginUrl("google");
 * // http://localhost:8000/auth/social/login/google
 * ```
 */
export function getSocialLoginUrl(
  provider: SocialProvider
): string {
  return `${API_BASE_URL}/auth/social/login/${provider}`;
}

/**
 * Renders the available social authentication buttons.
 *
 * @remarks
 * Currently supports Google OpenID Connect authentication.
 *
 * Selecting the Google button redirects the browser to the
 * FastAPI backend, which initiates the OAuth 2.0 authorization
 * code flow with PKCE.
 *
 * Authentication callbacks, token verification, and session
 * establishment are handled by the backend.
 *
 * @returns A React component containing the Google login button.
 */
export const SocialLoginButtons: React.FC = () => {
  /**
   * Initiates social authentication using a full-page redirect.
   *
   * @param provider - Supported social authentication provider.
   *
   * @remarks
   * A full-page redirect allows the backend to manage OAuth
   * state, PKCE, and provider-specific authentication.
   */
  const handleSocialLogin = (
    provider: SocialProvider
  ): void => {
    window.location.assign(
      getSocialLoginUrl(provider)
    );
  };

  return (
    <div className="flex flex-col gap-3 w-full max-w-sm mx-auto">
      <button
        type="button"
        onClick={() => handleSocialLogin("google")}
        className="flex items-center justify-center gap-3 w-full py-2.5 px-4 border border-gray-300 rounded-lg shadow-sm text-sm font-medium text-gray-700 bg-white hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500 transition-colors"
      >
        <svg
          className="w-5 h-5"
          viewBox="0 0 24 24"
          aria-hidden="true"
          focusable="false"
        >
          <path
            fill="#4285F4"
            d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.66-5.17 3.66-9.17z"
          />

          <path
            fill="#34A853"
            d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.95H1.2v3.15C3.18 21.31 7.23 24 12 24z"
          />

          <path
            fill="#FBBC05"
            d="M5.28 14.25c-.25-.72-.38-1.49-.38-2.25s.13-1.53.38-2.25V6.6H1.2C.43 8.14 0 9.87 0 12s.43 3.86 1.2 5.4l4.08-3.15z"
          />

          <path
            fill="#EA4335"
            d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.23 0 3.18 2.69 1.2 6.6l4.08 3.15c.95-2.84 3.6-4.95 6.72-4.95z"
          />
        </svg>

        Continue with Google
      </button>
    </div>
  );
};

export default SocialLoginButtons;