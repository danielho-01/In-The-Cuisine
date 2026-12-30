import { describe, expect, it } from "vitest";

import {
  getSocialLoginUrl,
} from "./SocialLoginButtons";

describe("SocialLoginButtons", () => {
  it("generates the Google login URL", () => {
    expect(
      getSocialLoginUrl("google")
    ).toMatch(/\/auth\/social\/login\/google$/);
  });

  it("generates the Microsoft login URL", () => {
    expect(
      getSocialLoginUrl("microsoft")
    ).toMatch(/\/auth\/social\/login\/microsoft$/);
  });
});