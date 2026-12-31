// frontend/src/schemas/common/phoneSchema.ts

import { z } from "zod";

import {
  isValidPhoneNumber,
  parsePhoneNumberFromString,
} from "libphonenumber-js";

export const ukPhoneSchema = z
  .string()
  .trim()
  .min(1, "UK phone number is required")
  .refine(
    (value) => !value || isValidPhoneNumber(value, "GB"),
    {
      message: "Enter a valid UK phone number",
    }
  )
  .transform((value) => {
    const phone = parsePhoneNumberFromString(value, "GB");

    return phone?.number ?? value;
  });