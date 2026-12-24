import { z } from 'zod';

export const userSchema = z.object({
  id: z.number(),
  name: z.string(),
  email: z.email(),
  phone_number: z.string().nullable().optional(),
  created_at: z.string(),
});

export const tokenSchema = z.object({
  access_token: z.string().min(1),
  token_type: z.literal('bearer'),
});

export const loginResponseSchema = tokenSchema.extend({
  user: userSchema,
});

export type User = z.infer<typeof userSchema>;
export type TokenResponse = z.infer<typeof tokenSchema>;
export type LoginResponse = z.infer<
  typeof loginResponseSchema
>;