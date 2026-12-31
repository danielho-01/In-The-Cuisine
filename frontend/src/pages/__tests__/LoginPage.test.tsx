// frontend\src\pages\__tests__\LoginPage.test.tsx
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { vi, describe, it, expect, beforeEach } from "vitest";

import LoginPage from "../LoginPage";

// Hoisted mocks
const { mockLogin, mockNavigate } = vi.hoisted(() => ({
  mockLogin: vi.fn(),
  mockNavigate: vi.fn(),
}));

// Mock authentication hook
vi.mock("../../hooks/useAuth", () => ({
  useAuth: () => ({
    login: mockLogin,
  }),
}));

// Mock navigation
vi.mock("react-router-dom", async () => {
  const actual =
    await vi.importActual<typeof import("react-router-dom")>(
      "react-router-dom"
    );

  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

/**
 * Integration tests for {@link LoginPage}, covering credential validation,
 * sign-in submission, and SSO email-conflict / linking recovery flows.
 */
describe("LoginPage Integration", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  /**
   * Renders {@link LoginPage} wrapped in a {@link MemoryRouter} at the given route.
   *
   * @param initialEntry - Initial router location including optional query params.
   * @returns The Testing Library render result.
   */
  const renderLoginPage = (initialEntry = "/login") => {
    return render(
      <MemoryRouter initialEntries={[initialEntry]}>
        <LoginPage />
      </MemoryRouter>
    );
  };

  /** Verifies that email, password, submit, and social provider buttons render. */
  it("renders email/password fields and social login buttons", () => {
    renderLoginPage();

    expect(
      screen.getByLabelText(/email address/i)
    ).toBeInTheDocument();

    expect(
      screen.getByLabelText(/password/i)
    ).toBeInTheDocument();

    expect(
      screen.getByRole("button", { name: /^sign in$/i })
    ).toBeInTheDocument();

    expect(
      screen.getByRole("button", {
        name: /continue with google/i,
      })
    ).toBeInTheDocument();

    expect(
      screen.getByRole("button", {
        name: /continue with microsoft/i,
      })
    ).toBeInTheDocument();
  });

  /**
   * Verifies that an SSO email conflict (`?error=account_conflict`) displays
   * explicit sign-in-first instructions so the user can authenticate before
   * linking their social provider.
   */
  it("displays sign-in-first linking guidance on SSO email conflict (?error=account_conflict)", () => {
    renderLoginPage("/login?error=account_conflict");

    const alert = screen.getByRole("alert");

    expect(alert).toHaveTextContent(
      /an account with this email already exists\. sign in with your email and password first, then link your social account/i
    );
  });

  /** Verifies clicking Dismiss removes the SSO `account_conflict` alert banner. */
  it("dismisses ?error=account_conflict when clicking Dismiss", async () => {
    const user = userEvent.setup();

    renderLoginPage("/login?error=account_conflict");

    expect(
      screen.getByText(/an account with this email already exists/i)
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /dismiss/i })
    );

    expect(
      screen.queryByText(/an account with this email already exists/i)
    ).not.toBeInTheDocument();
  });

  /**
   * Verifies the SSO conflict sign-in recovery path: after `?error=account_conflict`,
   * submitting valid email/password credentials clears the conflict notice,
   * calls `login`, and navigates to `/dashboard` where explicit linking happens.
   */
  it("completes sign-in after ?error=account_conflict and navigates to /dashboard for linking", async () => {
    const user = userEvent.setup();

    mockLogin.mockResolvedValueOnce(undefined);

    renderLoginPage("/login?error=account_conflict");

    expect(
      screen.getByText(/an account with this email already exists/i)
    ).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/email address/i),
      "customer@example.com"
    );

    await user.type(
      screen.getByLabelText(/password/i),
      "securepassword123"
    );

    await user.click(
      screen.getByRole("button", { name: /^sign in$/i })
    );

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalledWith({
        email: "customer@example.com",
        password: "securepassword123",
      });
    });

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith(
        "/dashboard",
        { replace: true }
      );
    });

    expect(
      screen.queryByText(/an account with this email already exists/i)
    ).not.toBeInTheDocument();
  });

  /** Verifies unrecognized social error codes fall back to a generic alert message. */
  it("displays a fallback error message for unknown social error codes", () => {
    renderLoginPage("/login?error=unexpected_code");

    expect(screen.getByRole("alert")).toHaveTextContent(
      /unable to complete social sign-in/i
    );
  });

  /** Verifies empty email and password fields surface validation messages without calling `login`. */
  it("shows validation errors for empty credentials", async () => {
    const user = userEvent.setup();

    renderLoginPage();

    await user.click(
      screen.getByRole("button", { name: /^sign in$/i })
    );

    expect(
      await screen.findByText(/email address is required/i)
    ).toBeInTheDocument();

    expect(
      await screen.findByText(/password is required/i)
    ).toBeInTheDocument();

    expect(mockLogin).not.toHaveBeenCalled();
  });

  /** Verifies malformed email input fails client-side validation. */
  it("rejects an invalid email address", async () => {
    const user = userEvent.setup();

    renderLoginPage();

    await user.type(
      screen.getByLabelText(/email address/i),
      "invalid-email"
    );

    await user.type(
      screen.getByLabelText(/password/i),
      "securepassword123"
    );

    await user.click(
      screen.getByRole("button", { name: /^sign in$/i })
    );

    expect(
      await screen.findByText(/please enter a valid email address/i)
    ).toBeInTheDocument();

    expect(mockLogin).not.toHaveBeenCalled();
  });

  /** Verifies valid credentials submit to `login` and navigate to `/dashboard`. */
  it("submits valid credentials and navigates to dashboard", async () => {
    const user = userEvent.setup();

    mockLogin.mockResolvedValueOnce(undefined);

    renderLoginPage();

    await user.type(
      screen.getByLabelText(/email address/i),
      "customer@example.com"
    );

    await user.type(
      screen.getByLabelText(/password/i),
      "securepassword123"
    );

    await user.click(
      screen.getByRole("button", { name: /^sign in$/i })
    );

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalledWith({
        email: "customer@example.com",
        password: "securepassword123",
      });

      expect(mockNavigate).toHaveBeenCalledWith(
        "/dashboard",
        { replace: true }
      );
    });
  });

  /** Verifies rejected `login` calls render a general error without navigating. */
  it("displays an error when authentication fails", async () => {
    const user = userEvent.setup();

    mockLogin.mockRejectedValueOnce(
      new Error("Invalid credentials")
    );

    renderLoginPage();

    await user.type(
      screen.getByLabelText(/email address/i),
      "customer@example.com"
    );

    await user.type(
      screen.getByLabelText(/password/i),
      "wrongpassword"
    );

    await user.click(
      screen.getByRole("button", { name: /^sign in$/i })
    );

    expect(
      await screen.findByText(/invalid email or password/i)
    ).toBeInTheDocument();

    expect(mockNavigate).not.toHaveBeenCalled();
  });

  /** Verifies submitting with an email but no password shows a password error. */
  it("does not submit when the password is missing", async () => {
    const user = userEvent.setup();

    renderLoginPage();

    await user.type(
      screen.getByLabelText(/email address/i),
      "customer@example.com"
    );

    await user.click(
      screen.getByRole("button", { name: /^sign in$/i })
    );

    expect(
      await screen.findByText(/password is required/i)
    ).toBeInTheDocument();

    expect(mockLogin).not.toHaveBeenCalled();
  });
});