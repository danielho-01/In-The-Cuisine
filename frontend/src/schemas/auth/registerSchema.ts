// frontend\src\schemas\auth\registerSchema.ts
import { z } from "zod";

import { emailSchema } from "../common/emailSchema";
import { passwordSchema } from "../common/passwordSchema";
import { ukPhoneSchema } from "../common/phoneSchema";

export const registerSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(2, "Name must contain at least 2 characters"),

    email: emailSchema,

    phone_number: ukPhoneSchema,

    password: passwordSchema,

    confirm_password: z.string(),
  })
  .refine(
    (data) => data.password === data.confirm_password,
    {
      message: "Passwords do not match",
      path: ["confirm_password"],
    }
  );

export type RegisterFormInput = z.input<typeof registerSchema>;

export type RegisterFormData = z.output<typeof registerSchema>;