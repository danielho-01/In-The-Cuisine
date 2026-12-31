import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { BrowserRouter } from "react-router-dom";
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

describe("LoginPage Integration", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const renderLoginPage = () => {
    return render(
      <BrowserRouter>
        <LoginPage />
      </BrowserRouter>
    );
  };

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