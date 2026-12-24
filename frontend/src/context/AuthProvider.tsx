// Connect TanStack Query with React Context.

import { useCallback, useMemo } from 'react';
import type { ReactNode } from 'react';

import type { LoginRequest } from '../types/auth';
import type { AuthStatus } from './AuthContext';

import { AuthContext } from './AuthContext';

import {
  useCurrentUser,
  useLogin,
  useLogout,
} from '../hooks/useAuthQueries';

interface AuthProviderProps {
  children: ReactNode;
}

export function AuthProvider({ children }: AuthProviderProps) {
  const currentUserQuery = useCurrentUser();
  const loginMutation = useLogin();
  const logoutMutation = useLogout();

  const user = currentUserQuery.data ?? null;

  const isLoading =
    currentUserQuery.isPending && currentUserQuery.isFetching;

  const isAuthenticated = !isLoading && user !== null;

  const status: AuthStatus = isLoading
    ? 'loading'
    : isAuthenticated
      ? 'authenticated'
      : 'unauthenticated';

  const login = useCallback(
    async (data: LoginRequest): Promise<void> => {
      await loginMutation.mutateAsync(data);
    },
    [loginMutation]
  );

  const logout = useCallback(
    async (): Promise<void> => {
      await logoutMutation.mutateAsync();
    },
    [logoutMutation]
  );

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