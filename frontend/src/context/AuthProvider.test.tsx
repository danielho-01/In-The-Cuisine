import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  render,
  screen,
  waitFor,
  fireEvent,
} from '@testing-library/react';

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import type { ReactNode } from 'react';

import { AuthProvider } from './AuthProvider';
import { useAuth } from '../hooks/useAuth';
import { authService } from '../services/authService';

vi.mock('../services/authService', () => ({
  authService: {
    getCurrentUser: vi.fn(),
    login: vi.fn(),
    logout: vi.fn(),
    register: vi.fn(),
  },
}));

const mockUser = {
  id: 1,
  name: 'Test Customer',
  email: 'customer@example.com',
};

function TestComponent() {
  const {
    user,
    status,
    isAuthenticated,
    isLoading,
    login,
    logout,
  } = useAuth();

  return (
    <div>
      <p data-testid="status">{status}</p>

      <p data-testid="authenticated">
        {String(isAuthenticated)}
      </p>

      <p data-testid="loading">
        {String(isLoading)}
      </p>

      <p data-testid="user">
        {user?.email ?? 'No user'}
      </p>

      <button
        onClick={() => {
          void login({
            email: 'customer@example.com',
            password: 'SecurePassword123!',
          }).catch(() => {
            // Expected authentication failure in tests.
          });
        }}
      >
        Login
      </button>

      <button
        onClick={() => {
          void logout().catch(() => {
            // Expected logout failure in tests.
          });
        }}
      >
        Logout
      </button>
    </div>
  );
}

function renderWithProviders(ui: ReactNode) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
      },
      mutations: {
        retry: false,
      },
    },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        {ui}
      </AuthProvider>
    </QueryClientProvider>
  );
}

describe('ITC-110 Authentication Context', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('starts in the loading state', () => {
    vi.mocked(authService.getCurrentUser).mockReturnValue(
      new Promise(() => {})
    );

    renderWithProviders(<TestComponent />);

    expect(screen.getByTestId('status')).toHaveTextContent(
      'loading'
    );

    expect(screen.getByTestId('loading')).toHaveTextContent(
      'true'
    );
  });

  it('restores an authenticated customer', async () => {
    vi.mocked(authService.getCurrentUser).mockResolvedValue(
      mockUser as Awaited<
        ReturnType<typeof authService.getCurrentUser>
      >
    );

    renderWithProviders(<TestComponent />);

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'authenticated'
      );
    });

    expect(screen.getByTestId('authenticated')).toHaveTextContent(
      'true'
    );

    expect(screen.getByTestId('user')).toHaveTextContent(
      'customer@example.com'
    );
  });

  it('becomes unauthenticated when session restoration fails', async () => {
    vi.mocked(authService.getCurrentUser).mockRejectedValue(
      new Error('Unauthorized')
    );

    renderWithProviders(<TestComponent />);

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'unauthenticated'
      );
    });

    expect(screen.getByTestId('authenticated')).toHaveTextContent(
      'false'
    );
  });

  it('updates authentication state after login', async () => {
    vi.mocked(authService.getCurrentUser).mockRejectedValue(
      new Error('Unauthorized')
    );

    vi.mocked(authService.login).mockResolvedValue({
      access_token: 'test-token',
      token_type: 'bearer',
      user: mockUser,
    } as Awaited<ReturnType<typeof authService.login>>);

    renderWithProviders(<TestComponent />);

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'unauthenticated'
      );
    });

    fireEvent.click(screen.getByText('Login'));

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'authenticated'
      );
    });
  });

  it('does not authenticate when login fails', async () => {
    vi.mocked(authService.getCurrentUser).mockRejectedValue(
      new Error('Unauthorized')
    );

    vi.mocked(authService.login).mockRejectedValue(
      new Error('Invalid credentials')
    );

    renderWithProviders(<TestComponent />);

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'unauthenticated'
      );
    });

    fireEvent.click(screen.getByText('Login'));

    await waitFor(() => {
      expect(authService.login).toHaveBeenCalled();
    });

    expect(screen.getByTestId('authenticated')).toHaveTextContent(
      'false'
    );
  });

  it('clears authentication state after logout', async () => {
    vi.mocked(authService.getCurrentUser).mockResolvedValue(
      mockUser as Awaited<
        ReturnType<typeof authService.getCurrentUser>
      >
    );

    vi.mocked(authService.logout).mockResolvedValue();

    renderWithProviders(<TestComponent />);

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'authenticated'
      );
    });

    fireEvent.click(screen.getByText('Logout'));

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'unauthenticated'
      );
    });
  });

  it('clears authentication state even if logout fails', async () => {
    vi.mocked(authService.getCurrentUser).mockResolvedValue(
      mockUser as Awaited<
        ReturnType<typeof authService.getCurrentUser>
      >
    );

    vi.mocked(authService.logout).mockRejectedValue(
      new Error('Server unavailable')
    );

    renderWithProviders(<TestComponent />);

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'authenticated'
      );
    });

    fireEvent.click(screen.getByText('Logout'));

    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent(
        'unauthenticated'
      );
    });
  });

  it('shares authentication state across components', async () => {
    vi.mocked(authService.getCurrentUser).mockResolvedValue(
      mockUser as Awaited<
        ReturnType<typeof authService.getCurrentUser>
      >
    );

    renderWithProviders(
      <>
        <TestComponent />
        <TestComponent />
      </>
    );

    await waitFor(() => {
      const elements = screen.getAllByTestId('authenticated');

      expect(elements).toHaveLength(2);

      elements.forEach((element) => {
        expect(element).toHaveTextContent('true');
      });
    });
  });

  it('throws when useAuth is used outside AuthProvider', () => {
    expect(() => render(<TestComponent />)).toThrow(
      'useAuth must be used within an AuthProvider'
    );
  });
});