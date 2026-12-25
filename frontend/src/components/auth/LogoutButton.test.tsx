import {
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';

import { MemoryRouter } from 'react-router-dom';

import { LogoutButton } from './LogoutButton';
import { useAuth } from '../../hooks/useAuth';

import type { AuthContextValue } from '../../context/AuthContext';

const { mockNavigate, mockLogout } = vi.hoisted(() => ({
  mockNavigate: vi.fn(),
  mockLogout: vi.fn(),
}));

vi.mock('../../hooks/useAuth', () => ({
  useAuth: vi.fn(),
}));

vi.mock('react-router-dom', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('react-router-dom')>();

  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

function renderLogoutButton() {
  return render(
    <MemoryRouter>
      <LogoutButton />
    </MemoryRouter>
  );
}

describe('ITC-111 Customer Logout Button', () => {
  beforeEach(() => {
    vi.clearAllMocks();

    const authContext: AuthContextValue = {
      user: {
        id: 1,
        name: 'Test Customer',
        email: 'customer@example.com',
        phone_number: '+442083661177',
        created_at: '2026-01-01T00:00:00Z',
      },
      status: 'authenticated',
      isAuthenticated: true,
      isLoading: false,
      login: vi.fn(),
      logout: mockLogout,
    };

    vi.mocked(useAuth).mockReturnValue(authContext);
  });

  it('renders the logout button', () => {
    renderLogoutButton();

    expect(
      screen.getByRole('button', { name: 'Logout' })
    ).toBeInTheDocument();
  });

  it('calls logout when clicked', async () => {
    mockLogout.mockResolvedValue(undefined);

    renderLogoutButton();

    fireEvent.click(
      screen.getByRole('button', { name: 'Logout' })
    );

    await waitFor(() => {
      expect(mockLogout).toHaveBeenCalledOnce();
    });
  });

  it('redirects to the public homepage after logout', async () => {
    mockLogout.mockResolvedValue(undefined);

    renderLogoutButton();

    fireEvent.click(
      screen.getByRole('button', { name: 'Logout' })
    );

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith(
        '/login',
        { replace: true }
      );
    });
  });

  it('redirects even when the logout request fails', async () => {
    mockLogout.mockRejectedValue(
      new Error('Server unavailable')
    );

    renderLogoutButton();

    fireEvent.click(
      screen.getByRole('button', { name: 'Logout' })
    );

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith(
        '/',
        { replace: true }
      );
    });
  });

  it('disables the button while logout is pending', async () => {
    let resolveLogout!: () => void;

    mockLogout.mockImplementation(
      () =>
        new Promise<void>((resolve) => {
          resolveLogout = resolve;
        })
    );

    renderLogoutButton();

    fireEvent.click(
      screen.getByRole('button', { name: 'Logout' })
    );

    expect(
      screen.getByRole('button', { name: 'Logging out...' })
    ).toBeDisabled();

    resolveLogout();

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith(
        '/',
        { replace: true }
      );
    });
  });

  it('prevents duplicate logout requests', async () => {
    let resolveLogout!: () => void;

    mockLogout.mockImplementation(
      () =>
        new Promise<void>((resolve) => {
          resolveLogout = resolve;
        })
    );

    renderLogoutButton();

    const button = screen.getByRole('button', {
      name: 'Logout',
    });

    fireEvent.click(button);
    fireEvent.click(button);

    expect(mockLogout).toHaveBeenCalledOnce();

    resolveLogout();

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledOnce();
    });
  });
});