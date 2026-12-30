// frontend\src\pages\LoginPage.tsx
import { useState } from "react";
import type { FormEvent } from "react";
import { useNavigate, Link } from "react-router-dom";

import { useAuth } from "../hooks/useAuth";
import { loginSchema } from "../schemas/auth/loginSchema";
import { SocialLoginButtons } from "../components/auth/SocialLoginButtons";

type LoginErrors = {
  email?: string;
  password?: string;
  general?: string;
};

export default function LoginPage() {
  const navigate = useNavigate();
  const { login } = useAuth();

  // Form state
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  // UI state
  const [errors, setErrors] = useState<LoginErrors>({});
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Handle form submission
  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();

    if (isSubmitting) {
      return;
    }

    setErrors({});

    // Validate form using Zod
    const result = loginSchema.safeParse({
      email: email.trim(),
      password,
    });

    if (!result.success) {
      const newErrors: LoginErrors = {};

      for (const issue of result.error.issues) {
        const field = issue.path[0];

        if (field === "email" && !newErrors.email) {
          newErrors.email = issue.message;
        }

        if (field === "password" && !newErrors.password) {
          newErrors.password = issue.message;
        }
      }

      setErrors(newErrors);
      return;
    }

    setIsSubmitting(true);

    try {
      // Submit validated credentials
      await login(result.data);

      // Authentication succeeded
      navigate("/dashboard", { replace: true });
    } catch {
      setErrors({
        general: "Invalid email or password.",
      });
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 py-12 px-4 sm:px-6 lg:px-8">
      <div className="max-w-md w-full space-y-8 bg-white p-8 rounded-xl shadow-md border border-gray-100">

        {/* Page heading */}
        <div>
          <h2 className="mt-6 text-center text-3xl font-extrabold text-gray-900">
            Sign in to your account
          </h2>

          <p className="mt-2 text-center text-sm text-gray-600">
            Or{" "}
            <Link
              to="/register"
              className="font-medium text-indigo-600 hover:text-indigo-500"
            >
              create a new account
            </Link>
          </p>
        </div>

        {/* General authentication error */}
        {errors.general && (
          <div
            className="bg-red-50 border-l-4 border-red-400 p-4 text-sm text-red-700"
            role="alert"
          >
            {errors.general}
          </div>
        )}

        {/* Login form */}
        <form
          className="mt-8 space-y-6"
          onSubmit={handleSubmit}
          noValidate
        >
          <div className="rounded-md shadow-sm space-y-4">

            {/* Email */}
            <div>
              <label
                htmlFor="email-address"
                className="block text-sm font-medium text-gray-700 mb-1"
              >
                Email address
              </label>

              <input
                id="email-address"
                name="email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);

                  if (errors.email) {
                    setErrors((prev) => ({
                      ...prev,
                      email: undefined,
                    }));
                  }
                }}
                aria-invalid={Boolean(errors.email)}
                aria-describedby={
                  errors.email ? "email-error" : undefined
                }
                disabled={isSubmitting}
                className={`appearance-none rounded-lg relative block w-full px-3 py-2 border ${
                  errors.email
                    ? "border-red-300 bg-red-50"
                    : "border-gray-300"
                } placeholder-gray-400 text-gray-900 focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm`}
                placeholder="customer@example.com"
              />

              {errors.email && (
                <p
                  id="email-error"
                  className="mt-1 text-xs text-red-600"
                >
                  {errors.email}
                </p>
              )}
            </div>

            {/* Password */}
            <div>
              <label
                htmlFor="password"
                className="block text-sm font-medium text-gray-700 mb-1"
              >
                Password
              </label>

              <input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);

                  if (errors.password) {
                    setErrors((prev) => ({
                      ...prev,
                      password: undefined,
                    }));
                  }
                }}
                aria-invalid={Boolean(errors.password)}
                aria-describedby={
                  errors.password ? "password-error" : undefined
                }
                disabled={isSubmitting}
                className={`appearance-none rounded-lg relative block w-full px-3 py-2 border ${
                  errors.password
                    ? "border-red-300 bg-red-50"
                    : "border-gray-300"
                } placeholder-gray-400 text-gray-900 focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm`}
                placeholder="••••••••"
              />

              {errors.password && (
                <p
                  id="password-error"
                  className="mt-1 text-xs text-red-600"
                >
                  {errors.password}
                </p>
              )}
            </div>
          </div>

          {/* Password recovery */}
          <div className="flex items-center justify-between">
            <div className="text-sm">
              <a
                href="#forgot"
                className="font-medium text-indigo-600 hover:text-indigo-500"
              >
                Forgot your password?
              </a>
            </div>
          </div>

          {/* Submit */}
          <div>
            <button
              type="submit"
              disabled={isSubmitting}
              className="group relative w-full flex justify-center py-2 px-4 border border-transparent text-sm font-medium rounded-md text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500 disabled:opacity-50"
            >
              {isSubmitting ? "Signing in..." : "Sign in"}
            </button>
          </div>
        </form>
        {/* Social authentication divider */}
          <div className="relative my-6">
            <div className="absolute inset-0 flex items-center">
              <div className="w-full border-t border-gray-300" />
            </div>

            <div className="relative flex justify-center text-sm">
              <span className="px-2 bg-white text-gray-500">
                Or continue with
              </span>
            </div>
          </div>

          {/* Google and Microsoft authentication */}
          <SocialLoginButtons />
      </div>
    </div>
  );
}