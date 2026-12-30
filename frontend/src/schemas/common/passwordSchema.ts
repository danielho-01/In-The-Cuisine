// frontend\src\schemas\common\passwordSchema.ts
import { z } from "zod";

export const passwordSchema = z
  .string()
  .min(1, "Password is required")
  .min(12, "Password must contain at least 12 characters")
  .regex(/[A-Z]/, "Must contain an uppercase letter")
  .regex(/[a-z]/, "Must contain a lowercase letter")
  .regex(/[0-9]/, "Must contain a number")
  .regex(/[^A-Za-z0-9]/, "Must contain a special character");