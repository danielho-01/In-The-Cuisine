// frontend/src/pages/auth/AuthCallback.tsx

import React, { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

export const AuthCallback: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    const error = searchParams.get("error");

    if (error) {
      // Map backend error codes to user-friendly messages
      const errorMap: Record<string, string> = {
        access_denied: "You cancelled the authentication request.",
        account_conflict: "An account with this email already exists using a different sign-in method.",
        expired_session: "Your sign-in session expired. Please try again.",
        authentication_failed: "We couldn't verify your credentials. Please try again.",
        unsupported_provider: "The selected authentication provider is not supported.",
        server_error: "An unexpected error occurred during login. Please try again later.",
      };

      setErrorMessage(errorMap[error] || "Authentication failed. Please try again.");
      return;
    }

    // If no error parameter is present, session cookies are already set by backend redirect.
    // Transition user to their protected dashboard.
    navigate("/dashboard", { replace: true });
  }, [searchParams, navigate]);

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 px-4">
      <div className="max-w-md w-full bg-white p-8 rounded-xl shadow-md text-center">
        {errorMessage ? (
          <div>
            <div className="mx-auto flex items-center justify-center h-12 w-12 rounded-full bg-red-100 text-red-600 mb-4">
              ⚠️
            </div>
            <h2 className="text-xl font-bold text-gray-900 mb-2">Sign-In Problem</h2>
            <p className="text-sm text-gray-600 mb-6">{errorMessage}</p>
            <button
              onClick={() => navigate("/login", { replace: true })}
              className="w-full py-2 px-4 bg-indigo-600 text-white rounded-lg hover:bg-indigo-700 transition-colors font-medium text-sm"
            >
              Back to Login
            </button>
          </div>
        ) : (
          <div>
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-indigo-600 mx-auto mb-4"></div>
            <h2 className="text-lg font-medium text-gray-900">Completing sign in...</h2>
            <p className="text-sm text-gray-500 mt-1">Please wait while we secure your session.</p>
          </div>
        )}
      </div>
    </div>
  );
};