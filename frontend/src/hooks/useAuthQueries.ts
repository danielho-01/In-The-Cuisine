// Manages authentication requests and queries using TanStack Query.
// Providing hooks for login, logout, registration, and fetching the current user.
import {
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';

import { authService } from '../services/authService';

import type {
  LoginRequest,
  RegisterRequest,
} from '../types/auth';

const authKeys = {
  all: ['auth'] as const,
  currentUser: ['auth', 'me'] as const,
};

export function useCurrentUser(enabled = true) {
  return useQuery({
    queryKey: authKeys.currentUser,
    queryFn: authService.getCurrentUser,
    enabled,
    retry: false,
  });
}

export function useLogin() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (data: LoginRequest) =>
      authService.login(data),

    onSuccess: async (result) => {
      await queryClient.cancelQueries({
        queryKey: authKeys.currentUser,
      });

      queryClient.setQueryData(
        authKeys.currentUser,
        result.user
      );
    },
  });
}

export function useRegister() {
  return useMutation({
    mutationFn: (data: RegisterRequest) =>
      authService.register(data),
  });
}

export function useLogout() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: authService.logout,

    onMutate: async () => {
      await queryClient.cancelQueries({
        queryKey: authKeys.all,
      });

      queryClient.setQueryData(
        authKeys.currentUser,
        null
      );
    },

    onSettled: () => {
      queryClient.setQueryData(
        authKeys.currentUser,
        null
      );
    },
  });
}