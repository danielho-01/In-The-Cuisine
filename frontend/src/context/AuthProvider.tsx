// Connect TanStack Query with React Context.
import type { ReactNode } from 'react';

import type { LoginRequest } from '../types/auth';
import type { AuthStatus } from './authContext';

import { AuthContext } from './authContext';

import {
  useCurrentUser,
  useLogin,
  useLogout,
} from '../hooks/useAuthQueries';

interface AuthProviderProps {
  children: ReactNode;
}

export function AuthProvider({ children }: AuthProviderProps) {
  // Authentication queries and mutations
  const currentUserQuery = useCurrentUser();
  const loginMutation = useLogin();
  const logoutMutation = useLogout();

  // TanStack Query is the single source of truth
  const user = currentUserQuery.data ?? null;

  // Authentication loading state
  const isLoading =
    currentUserQuery.isPending && currentUserQuery.isFetching;

  // Authentication status
  const isAuthenticated = !isLoading && user !== null;

  const status: AuthStatus = isLoading
    ? 'loading'
    : isAuthenticated
      ? 'authenticated'
      : 'unauthenticated';

  // Login action
  const login = useCallback(
    async (data: LoginRequest): Promise<void> => {
      await loginMutation.mutateAsync(data);
    },
    [loginMutation]
  );

  // Logout action
  const logout = useCallback(
    async (): Promise<void> => {
      await logoutMutation.mutateAsync();
    },
    [logoutMutation]
  );

  // Shared authentication context
  const value = useMemo(
    () => ({
      user,
      status,
      isAuthenticated,
      isLoading,
      login,
      logout,
    }),
    [
      user,
      status,
      isAuthenticated,
      isLoading,
      login,
      logout,
    ]
  );

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
}