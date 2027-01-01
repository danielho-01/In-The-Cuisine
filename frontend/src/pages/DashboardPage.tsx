// src/pages/DashboardPage.tsx
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { useAuth } from "../hooks/useAuth";
import {
  authService,
  startSocialLink,
  type SocialProvider,
} from "../services/authService";

/**
 * User-facing error messages for query parameters returned after an explicit
 * social account-linking callback redirect.
 */
const LINK_ERROR_MESSAGES: Record<string, string> = {
  reauth_required:
    "Please sign in again recently before linking a social account.",
  account_conflict:
    "This social account is already linked to another account.",
  access_denied:
    "Account linking was cancelled. No changes were made to your account.",
  expired_session:
    "Your linking session expired. Please try linking your account again.",
  authentication_failed:
    "Could not verify the social provider account. Please try again.",
};

/** Fallback message when the callback returns an unrecognized error code. */
const DEFAULT_LINK_ERROR_MESSAGE =
  "Unable to complete social account linking. Please try again.";

/**
 * Formats a provider identifier for display in UI labels and banners.
 *
 * @param provider - Social provider slug (`"google"` or `"microsoft"`).
 * @returns Human-readable provider name.
 */
function formatProviderName(provider: string): string {
  if (provider === "google") {
    return "Google";
  }
  if (provider === "microsoft") {
    return "Microsoft";
  }
  return provider;
}

/**
 * Renders the authenticated user dashboard with explicit social account
 * linking controls and callback status feedback.
 *
 * @returns The dashboard page JSX element.
 */
export default function DashboardPage() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [linkingProvider, setLinkingProvider] = useState<SocialProvider | null>(
    null
  );
  const [refreshWarning, setRefreshWarning] = useState<string | null>(null);

  const linkedProvider = searchParams.get("linked");
  const linkErrorCode = searchParams.get("error");

  useEffect(() => {
    if (!linkedProvider) {
      return;
    }

    let active = true;
    setRefreshWarning(null);

    void authService
      .refreshCurrentUser()
      .catch(() => {
        if (active) {
          setRefreshWarning(
            "Your account was linked, though refreshing your profile details failed."
          );
        }
      });

    return () => {
      active = false;
    };
  }, [linkedProvider]);

  const statusBanner = useMemo(() => {
    if (linkedProvider) {
      return {
        tone: "success" as const,
        message: `${formatProviderName(linkedProvider)} account linked successfully.`,
      };
    }

    if (linkErrorCode) {
      return {
        tone: "error" as const,
        message:
          LINK_ERROR_MESSAGES[linkErrorCode] ?? DEFAULT_LINK_ERROR_MESSAGE,
      };
    }

    return null;
  }, [linkedProvider, linkErrorCode]);

  /**
   * Clears `linked` and `error` query parameters from the URL after the user
   * dismisses a status banner.
   */
  const clearStatusParams = () => {
    setRefreshWarning(null);
    const nextParams = new URLSearchParams(searchParams);
    nextParams.delete("linked");
    nextParams.delete("error");
    setSearchParams(nextParams, { replace: true });
  };

  /**
   * Starts explicit social account linking for the selected provider.
   *
   * @param provider - Social provider selected by the authenticated user.
   */
  const handleStartLink = (provider: SocialProvider) => {
    if (linkingProvider) {
      return;
    }

    setLinkingProvider(provider);
    startSocialLink(provider);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 py-12 px-4 sm:px-6 lg:px-8">
      <div className="max-w-md w-full bg-white p-8 rounded-xl shadow-md space-y-6 border border-gray-100">
        <div className="text-center">
          <h1 className="text-2xl font-bold text-gray-900 mb-2">
            Welcome to your Dashboard
          </h1>
          <p className="text-gray-600">
            {user?.email
              ? `Signed in as ${user.email}.`
              : "You have successfully logged in."}
          </p>
        </div>

        {statusBanner && (
          <div
            role="alert"
            className={
              statusBanner.tone === "success"
                ? "bg-green-50 border-l-4 border-green-500 p-4 text-sm text-green-800 flex items-start justify-between gap-3"
                : "bg-red-50 border-l-4 border-red-500 p-4 text-sm text-red-800 flex items-start justify-between gap-3"
            }
          >
            <p>{statusBanner.message}</p>
            <button
              type="button"
              onClick={clearStatusParams}
              className="text-xs font-medium underline shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {refreshWarning && (
          <div
            role="status"
            className="bg-amber-50 border-l-4 border-amber-400 p-4 text-sm text-amber-900"
          >
            {refreshWarning}
          </div>
        )}

        <div className="border-t border-gray-200 pt-5 space-y-3">
          <h2 className="text-sm font-semibold text-gray-900">
            Linked Social Accounts
          </h2>
          <p className="text-xs text-gray-500">
            Connect a social provider to sign in without a password after
            verifying your account.
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            <button
              type="button"
              disabled={linkingProvider !== null}
              onClick={() => handleStartLink("google")}
              className="w-full py-2 px-4 border border-gray-300 rounded-md text-sm font-medium text-gray-700 bg-white hover:bg-gray-50 disabled:opacity-50"
            >
              {linkingProvider === "google"
                ? "Redirecting..."
                : "Link Google"}
            </button>

            <button
              type="button"
              disabled={linkingProvider !== null}
              onClick={() => handleStartLink("microsoft")}
              className="w-full py-2 px-4 border border-gray-300 rounded-md text-sm font-medium text-gray-700 bg-white hover:bg-gray-50 disabled:opacity-50"
            >
              {linkingProvider === "microsoft"
                ? "Redirecting..."
                : "Link Microsoft"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}