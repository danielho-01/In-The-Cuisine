// frontend\src\pages\__tests__\DashboardPage.test.tsx
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { vi, describe, it, expect, beforeEach } from "vitest";

import DashboardPage from "../DashboardPage";

// Hoisted mocks
const { mockStartSocialLink, mockRefreshCurrentUser, mockUseAuth } =
  vi.hoisted(() => ({
    mockStartSocialLink: vi.fn(),
    mockRefreshCurrentUser: vi.fn(),
    mockUseAuth: vi.fn(),
  }));

// Mock authentication hook
vi.mock("../../hooks/useAuth", () => ({
  useAuth: () => mockUseAuth(),
}));

// Mock auth service helpers
vi.mock("../../services/authService", () => ({
  startSocialLink: (provider: "google" | "microsoft") =>
    mockStartSocialLink(provider),
  authService: {
    refreshCurrentUser: () => mockRefreshCurrentUser(),
  },
}));

/**
 * Integration tests for {@link DashboardPage}, covering explicit SSO account
 * linking/merge controls, callback status banners, and user profile refresh.
 */
describe("DashboardPage Social Linking", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockUseAuth.mockReturnValue({
      user: {
        id: 17,
        email: "customer@example.com",
      },
    });
    mockRefreshCurrentUser.mockResolvedValue({
      id: 17,
      email: "customer@example.com",
    });
  });

  /**
   * Renders {@link DashboardPage} inside a {@link MemoryRouter} at the given route.
   *
   * @param initialEntry - Initial router location including optional query params.
   * @returns The Testing Library render result.
   */
  const renderDashboardPage = (initialEntry = "/dashboard") => {
    return render(
      <MemoryRouter initialEntries={[initialEntry]}>
        <DashboardPage />
      </MemoryRouter>
    );
  };

  /** Verifies the dashboard heading, signed-in email, and link buttons render. */
  it("renders dashboard content and Link Google / Link Microsoft buttons", () => {
    renderDashboardPage();

    expect(
      screen.getByRole("heading", { name: /welcome to your dashboard/i })
    ).toBeInTheDocument();

    expect(
      screen.getByText(/signed in as customer@example.com/i)
    ).toBeInTheDocument();

    expect(
      screen.getByRole("button", { name: /link google/i })
    ).toBeInTheDocument();

    expect(
      screen.getByRole("button", { name: /link microsoft/i })
    ).toBeInTheDocument();
  });

  /** Verifies clicking Link Google initiates explicit Google linking and disables buttons. */
  it("calls startSocialLink('google') when clicking Link Google", async () => {
    const user = userEvent.setup();

    renderDashboardPage();

    const googleButton = screen.getByRole("button", {
      name: /link google/i,
    });
    const microsoftButton = screen.getByRole("button", {
      name: /link microsoft/i,
    });

    await user.click(googleButton);

    expect(mockStartSocialLink).toHaveBeenCalledTimes(1);
    expect(mockStartSocialLink).toHaveBeenCalledWith("google");
    expect(screen.getByRole("button", { name: /redirecting/i })).toBeDisabled();
    expect(microsoftButton).toBeDisabled();
  });

  /** Verifies clicking Link Microsoft initiates explicit Microsoft linking. */
  it("calls startSocialLink('microsoft') when clicking Link Microsoft", async () => {
    const user = userEvent.setup();

    renderDashboardPage();

    await user.click(
      screen.getByRole("button", { name: /link microsoft/i })
    );

    expect(mockStartSocialLink).toHaveBeenCalledTimes(1);
    expect(mockStartSocialLink).toHaveBeenCalledWith("microsoft");
  });

  /**
   * Verifies the SSO merge completion flow after returning with `?linked=google`:
   * displays the success banner and refreshes the authenticated user profile.
   */
  it("completes SSO merge feedback and refreshes current user when ?linked=google is present", async () => {
    renderDashboardPage("/dashboard?linked=google");

    expect(screen.getByRole("alert")).toHaveTextContent(
      /google account linked successfully/i
    );

    await waitFor(() => {
      expect(mockRefreshCurrentUser).toHaveBeenCalledTimes(1);
    });
  });

  /**
   * Verifies explicit Microsoft account linking completion when `?linked=microsoft`
   * is returned on the dashboard.
   */
  it("displays success banner and refreshes current user when ?linked=microsoft is present", async () => {
    renderDashboardPage("/dashboard?linked=microsoft");

    expect(screen.getByRole("alert")).toHaveTextContent(
      /microsoft account linked successfully/i
    );

    await waitFor(() => {
      expect(mockRefreshCurrentUser).toHaveBeenCalledTimes(1);
    });
  });

  /**
   * Verifies linking conflict handling when the social identity is already
   * linked to another account (`?error=account_conflict`).
   */
  it("displays conflict message when ?error=account_conflict is returned during linking", () => {
    renderDashboardPage("/dashboard?error=account_conflict");

    expect(screen.getByRole("alert")).toHaveTextContent(
      /this social account is already linked to another account/i
    );

    expect(mockRefreshCurrentUser).not.toHaveBeenCalled();
  });

  /** Verifies `?error=reauth_required` renders the reauthentication guidance alert. */
  it("displays reauthentication message when ?error=reauth_required is present", () => {
    renderDashboardPage("/dashboard?error=reauth_required");

    expect(screen.getByRole("alert")).toHaveTextContent(
      /please sign in again recently before linking a social account/i
    );

    expect(mockRefreshCurrentUser).not.toHaveBeenCalled();
  });

  /** Verifies clicking Dismiss removes the callback status alert banner. */
  it("dismisses status banner when clicking Dismiss", async () => {
    const user = userEvent.setup();

    renderDashboardPage("/dashboard?error=reauth_required");

    expect(screen.getByRole("alert")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /dismiss/i }));

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});