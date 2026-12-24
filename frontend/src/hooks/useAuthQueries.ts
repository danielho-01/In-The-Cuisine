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

export function useCurrentUser(enabled = true) {
  return useQuery({
    queryKey: ['auth', 'me'],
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

    onSuccess: (result) => {
      queryClient.setQueryData(
        ['auth', 'me'],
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

    onSettled: () => {
      queryClient.removeQueries({
        queryKey: ['auth'],
      });
    },
  });
}